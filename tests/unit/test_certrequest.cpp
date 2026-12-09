/**
 * @file
 *
 * The messages of client authentication: the CertificateRequest of each
 * version, parsed and built, with the alert each refusal carries and the caps
 * on its lists; the Certificate that echoes a request context and the empty
 * one; the post_handshake_auth extension; and the raw transcript a TLS 1.2
 * CertificateVerify signs.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "sim.h"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <memory>

using namespace gtlstest;

namespace {

void put16(Bytes & b, size_t v) { b.push_back(static_cast<unsigned char>(v >> 8)); b.push_back(static_cast<unsigned char>(v)); }
void put(Bytes & b, const Bytes & o) { b.insert(b.end(), o.begin(), o.end()); }

Bytes ext(unsigned type, const Bytes & data) {
  Bytes e;
  put16(e, type);
  put16(e, data.size());
  put(e, data);
  return e;
}

/** A u16-length vector. */
Bytes v16(const Bytes & data) {
  Bytes out;
  put16(out, data.size());
  put(out, data);
  return out;
}

/** A u8-length vector. */
Bytes v8(const Bytes & data) {
  Bytes out;
  out.push_back(static_cast<unsigned char>(data.size()));
  put(out, data);
  return out;
}

/** A DER length. */
Bytes der_len(size_t n) {
  if (n < 128) {
    return {static_cast<unsigned char>(n)};
  }
  if (n < 256) {
    return {0x81, static_cast<unsigned char>(n)};
  }
  return {0x82, static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)};
}

Bytes dtlv(unsigned char tag, const Bytes & value) {
  Bytes out{tag};
  put(out, der_len(value.size()));
  put(out, value);
  return out;
}

/** A Name of one RDN, commonName = @p cn as a UTF8String. */
Bytes name(const std::string & cn) {
  Bytes atv = dtlv(0x06, {0x55, 0x04, 0x03});
  put(atv, dtlv(0x0c, Bytes(cn.begin(), cn.end())));
  return dtlv(0x30, dtlv(0x31, dtlv(0x30, atv)));
}

/** A well-formed Name exactly @p total bytes long (at least 13). */
Bytes name_of_size(size_t total) {
  for (size_t cn = 0; cn < total; cn++) {
    Bytes n = name(std::string(cn, 'a'));
    if (n.size() == total) {
      return n;
    }
    if (n.size() > total) {
      break;
    }
  }
  ADD_FAILURE() << "no Name of " << total << " bytes";
  return {};
}

/** A list of @p count schemes, each 0x0804 (rsa_pss_rsae_sha256). */
Bytes schemes(size_t count) {
  Bytes s;
  for (size_t i = 0; i < count; i++) {
    put16(s, 0x0804);
  }
  return v16(s);
}

/** A DistinguishedName list's contents. */
Bytes dn_list(const std::vector<Bytes> & names) {
  Bytes out;
  for (const Bytes & n : names) {
    put(out, v16(n));
  }
  return out;
}

/** One OIDFilter. */
Bytes filter(const Bytes & oid, const Bytes & values) {
  Bytes f = v8(oid);
  put(f, v16(values));
  return f;
}

/** A TLS 1.3 CertificateRequest body: the context, then these extensions. */
Bytes req13(const Bytes & context, const std::vector<Bytes> & exts) {
  Bytes body = v8(context);
  Bytes block;
  for (const Bytes & e : exts) {
    put(block, e);
  }
  put(body, v16(block));
  return body;
}

Bytes sig_ext(size_t count = 2) { return ext(GTLS_EXT_SIGNATURE_ALGORITHMS, schemes(count)); }

/** A TLS 1.2 CertificateRequest body. */
Bytes req12(const Bytes & types, const Bytes & sig_list, const Bytes & names) {
  Bytes body = v8(types);
  put(body, sig_list);
  put(body, v16(names));
  return body;
}

GTLS_Limits limits() {
  GTLS_Limits l;
  gtls_limits_default(&l);
  return l;
}

/** A parse, with the bytes its views point into kept alive beside it. */
struct Parsed {
  std::shared_ptr<Bytes> body;
  GTLS_Result result;
  unsigned alert;
  GTLS_CertRequest cr;
};

Parsed parse_with(GTLS_Result (*fn)(const void *, size_t, const GTLS_Limits *, GTLS_CertRequest *, unsigned *),
    const Bytes & body, const GTLS_Limits & l) {
  Parsed p;
  p.body = std::make_shared<Bytes>(body);
  p.alert = 0xffff;
  std::memset(&p.cr, 0, sizeof p.cr);
  p.result = fn(p.body->data(), p.body->size(), &l, &p.cr, &p.alert);
  return p;
}

Parsed parse13(const Bytes & body, const GTLS_Limits & l = limits()) {
  return parse_with(gtls_msg_parse_certificate_request, body, l);
}

Parsed parse12(const Bytes & body, const GTLS_Limits & l = limits()) {
  return parse_with(gtls_msg_parse_certificate_request12, body, l);
}

#define EXPECT_REFUSED(parsed, res, al)  \
  do {                                   \
    Parsed q_ = (parsed);                \
    EXPECT_EQ(q_.result, (res));         \
    EXPECT_EQ(q_.alert, (al));           \
  } while (0)

std::vector<Bytes> authorities_of(const GTLS_CertRequest & cr) {
  std::vector<Bytes> out;
  size_t off = 0;
  const unsigned char * dn;
  size_t n;
  while (gtls_msg_cr_authority_next(&cr, &off, &dn, &n)) {
    out.emplace_back(dn, dn + n);
  }
  return out;
}

Bytes built(GTLS_Result (*fn)(const GTLS_CertRequestParams *, GTLS_Buf *), const GTLS_CertRequestParams & p,
    GTLS_Result want = GTLS_OK) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 20);
  EXPECT_EQ(fn(&p, &b), want);
  Bytes out = want == GTLS_OK ? Bytes(b.data, b.data + b.len) : Bytes();
  gtls_buf_free(&b);
  return out;
}

const Bytes kCtx = {0xaa, 0xbb, 0xcc};

}  // namespace

/* ------------------------------------------------------------ TLS 1.3 parse */

TEST(CertRequest13, AContextAndSignatureAlgorithmsAreAWholeRequest) {
  Parsed p = parse13(req13(kCtx, {sig_ext(3)}));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_EQ(p.alert, 0xffffu) << "the alert is written only on a refusal";
  EXPECT_FALSE(p.cr.tls12);
  EXPECT_EQ(Bytes(p.cr.context, p.cr.context + p.cr.context_len), kCtx);
  EXPECT_EQ(p.cr.sig_alg_count, 3u);
  EXPECT_EQ(p.cr.sig_algs[0], 0x0804);
  EXPECT_FALSE(p.cr.has_sig_algs_cert);
  EXPECT_FALSE(p.cr.has_authorities);
  EXPECT_FALSE(p.cr.has_filters);
  EXPECT_EQ(p.cr.cert_type_count, 0u);
}

TEST(CertRequest13, EveryExtensionItCarriesIsRead) {
  Bytes sigs;
  put16(sigs, 0x0403);
  put16(sigs, 0x0807);
  put16(sigs, 0xfefe); /* unknown: kept, the client decides */
  Bytes certs;
  put16(certs, 0x0401);
  const Bytes a = name("Root A");
  const Bytes b = name("Root B");
  const Bytes ku_oid = {0x55, 0x1d, 0x0f};
  const Bytes eku_oid = {0x55, 0x1d, 0x25};
  Bytes filters = filter(ku_oid, {0x03, 0x02, 0x05, 0xa0});
  put(filters, filter(eku_oid, {}));
  Parsed p = parse13(req13({}, {
      ext(GTLS_EXT_STATUS_REQUEST, {}), /* empty in a request (RFC 8446 section 4.4.2.1) */
      ext(GTLS_EXT_SIGNATURE_ALGORITHMS, v16(sigs)),
      ext(0x1a1a, {0x00}), /* a type not named here: ignored */
      ext(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, v16(certs)),
      ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list({a, b}))),
      ext(GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP, {}),
      ext(GTLS_EXT_OID_FILTERS, v16(filters)),
  }));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_EQ(p.cr.context_len, 0u);
  EXPECT_TRUE(p.cr.has_status_request);
  ASSERT_EQ(p.cr.sig_alg_count, 3u);
  EXPECT_EQ(p.cr.sig_algs[1], 0x0807);
  EXPECT_EQ(p.cr.sig_algs[2], 0xfefe);
  ASSERT_TRUE(p.cr.has_sig_algs_cert);
  ASSERT_EQ(p.cr.sig_alg_cert_count, 1u);
  EXPECT_EQ(p.cr.sig_algs_cert[0], 0x0401);
  ASSERT_TRUE(p.cr.has_authorities);
  EXPECT_EQ(p.cr.authority_count, 2u);
  EXPECT_EQ(authorities_of(p.cr), (std::vector<Bytes>{a, b}));
  ASSERT_TRUE(p.cr.has_filters);
  ASSERT_EQ(p.cr.filter_count, 2u);
  size_t off = 0;
  const unsigned char * oid;
  const unsigned char * values;
  size_t oid_len, values_len;
  ASSERT_TRUE(gtls_msg_cr_filter_next(&p.cr, &off, &oid, &oid_len, &values, &values_len));
  EXPECT_EQ(Bytes(oid, oid + oid_len), ku_oid);
  EXPECT_EQ(Bytes(values, values + values_len), (Bytes{0x03, 0x02, 0x05, 0xa0}));
  ASSERT_TRUE(gtls_msg_cr_filter_next(&p.cr, &off, &oid, &oid_len, &values, &values_len));
  EXPECT_EQ(Bytes(oid, oid + oid_len), eku_oid);
  EXPECT_EQ(values_len, 0u);
  EXPECT_FALSE(gtls_msg_cr_filter_next(&p.cr, &off, &oid, &oid_len, &values, &values_len));
}

TEST(CertRequest13, WithoutSignatureAlgorithmsItIsMissingExtension) {
  EXPECT_REFUSED(parse13(req13({}, {ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list({name("A")})))})),
      GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION);
  EXPECT_REFUSED(parse13(req13({}, {ext(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, schemes(1))})),
      GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION);
  EXPECT_REFUSED(parse13(req13({}, {ext(0x1a1a, {})})), GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION);
}

TEST(CertRequest13, AnEmptyExtensionBlockIsADecodeError) {
  /* Extension extensions<2..2^16-1>: the shape is wrong before anything is missing. */
  EXPECT_REFUSED(parse13(req13(kCtx, {})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes one = v8({});
  put(one, Bytes{0x00, 0x01, 0x00});
  EXPECT_REFUSED(parse13(one), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
}

TEST(CertRequest13, TwoExtensionsOfOneTypeAreIllegalParameter) {
  EXPECT_REFUSED(parse13(req13({}, {sig_ext(), sig_ext()})), GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
  EXPECT_REFUSED(parse13(req13({}, {sig_ext(), ext(0x1a1a, {}), ext(0x1a1a, {})})), GTLS_ERR_PROTOCOL,
      GTLS_ALERT_ILLEGAL_PARAMETER);
}

TEST(CertRequest13, AnExtensionThisLibraryNamesThatIsNotForARequestIsIllegalParameter) {
  const unsigned forbidden[] = {GTLS_EXT_SERVER_NAME, GTLS_EXT_MAX_FRAGMENT_LENGTH, GTLS_EXT_SUPPORTED_GROUPS,
      GTLS_EXT_EC_POINT_FORMATS, GTLS_EXT_USE_SRTP, GTLS_EXT_HEARTBEAT, GTLS_EXT_ALPN,
      GTLS_EXT_CLIENT_CERT_TYPE, GTLS_EXT_SERVER_CERT_TYPE, GTLS_EXT_PADDING, GTLS_EXT_EXTENDED_MASTER_SECRET,
      GTLS_EXT_RECORD_SIZE_LIMIT, GTLS_EXT_SESSION_TICKET, GTLS_EXT_PRE_SHARED_KEY, GTLS_EXT_EARLY_DATA,
      GTLS_EXT_SUPPORTED_VERSIONS, GTLS_EXT_COOKIE, GTLS_EXT_PSK_KEY_EXCHANGE_MODES,
      GTLS_EXT_POST_HANDSHAKE_AUTH, GTLS_EXT_KEY_SHARE, GTLS_EXT_RENEGOTIATION_INFO};
  for (unsigned t : forbidden) {
    SCOPED_TRACE(t);
    EXPECT_REFUSED(parse13(req13({}, {sig_ext(), ext(t, {})})), GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);
    /* before the signature list too: no extension is judged by its place */
    EXPECT_REFUSED(parse13(req13({}, {ext(t, {0x00}), sig_ext()})), GTLS_ERR_PROTOCOL,
        GTLS_ALERT_ILLEGAL_PARAMETER);
  }
  /* The allowed ones this client does not answer, and types not named, pass;
   * status_request, which is read, is empty there and has its own test. */
  EXPECT_EQ(parse13(req13({}, {sig_ext(), ext(GTLS_EXT_STATUS_REQUEST, {})})).result, GTLS_OK);
  for (unsigned t : {GTLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP, 17u, 22u, 46u, 0x0a0au,
           0xfe0du}) {
    SCOPED_TRACE(t);
    EXPECT_EQ(parse13(req13({}, {sig_ext(), ext(t, {0x01, 0x02})})).result, GTLS_OK);
  }
}

TEST(CertRequest13, SignatureListsMustBeNonEmptyEvenAndWhole) {
  for (unsigned type : {GTLS_EXT_SIGNATURE_ALGORITHMS, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT}) {
    SCOPED_TRACE(type);
    auto with = [&](const Bytes & body) {
      return type == GTLS_EXT_SIGNATURE_ALGORITHMS ? parse13(req13({}, {ext(type, body)}))
                                                   : parse13(req13({}, {sig_ext(), ext(type, body)}));
    };
    EXPECT_REFUSED(with({0x00, 0x00}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
    EXPECT_REFUSED(with({0x00, 0x03, 0x08, 0x04, 0x08}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
    EXPECT_REFUSED(with({0x00, 0x02, 0x08, 0x04, 0x00}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
    EXPECT_REFUSED(with({0x00, 0x04, 0x08, 0x04}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
    EXPECT_REFUSED(with({0x00}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
    EXPECT_REFUSED(with({}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  }
}

TEST(CertRequest13, ASignatureListHoldsAtMostTheClientHelloCap) {
  Parsed p = parse13(req13({}, {sig_ext(GTLS_CH_LIST_MAX)}));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_EQ(p.cr.sig_alg_count, GTLS_CH_LIST_MAX);
  EXPECT_REFUSED(parse13(req13({}, {sig_ext(GTLS_CH_LIST_MAX + 1)})), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
  p = parse13(req13({}, {sig_ext(1), ext(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, schemes(GTLS_CH_LIST_MAX))}));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_EQ(p.cr.sig_alg_cert_count, GTLS_CH_LIST_MAX);
  EXPECT_REFUSED(parse13(req13({}, {sig_ext(1), ext(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT,
                                                         schemes(GTLS_CH_LIST_MAX + 1))})),
      GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
}

TEST(CertRequest13, TheAuthoritiesListIsNeverEmptyAndHoldsOnlyNames) {
  auto with = [](const Bytes & body) {
    return parse13(req13({}, {sig_ext(), ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, body)}));
  };
  EXPECT_REFUSED(with(v16({})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);   /* <3..2^16-1> */
  EXPECT_REFUSED(with(v16({0x00, 0x00})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(with(v16({0x00, 0x00, 0x00})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR); /* an empty name */
  /* three bytes, a one-byte name that is not a Name */
  EXPECT_REFUSED(with(v16({0x00, 0x01, 0x30})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(with(v16(dn_list({{0x04, 0x01, 0x41}}))), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes bad_rdn = dtlv(0x30, dtlv(0x31, {}));  /* an empty RDN */
  EXPECT_REFUSED(with(v16(dn_list({name("A"), bad_rdn}))), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes trailing = name("A");
  trailing.push_back(0x00);
  EXPECT_REFUSED(with(v16(dn_list({trailing}))), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes cut = v16(dn_list({name("A")}));
  cut.pop_back();
  cut[1]--;
  EXPECT_REFUSED(with(cut), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes after = v16(dn_list({name("A")}));
  after.push_back(0x00);
  EXPECT_REFUSED(with(after), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  /* The empty Name, SEQUENCE {}, is a Name. */
  Parsed p = with(v16(dn_list({{0x30, 0x00}})));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_EQ(p.cr.authority_count, 1u);
}

TEST(CertRequest13, OidFiltersMayBeEmptyAndEachOidIsNot) {
  auto with = [](const Bytes & body) { return parse13(req13({}, {sig_ext(), ext(GTLS_EXT_OID_FILTERS, body)})); };
  Parsed p = with(v16({}));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_TRUE(p.cr.has_filters);
  EXPECT_EQ(p.cr.filter_count, 0u);
  EXPECT_REFUSED(with(v16(filter({}, {}))), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes cut = filter({0x55, 0x1d, 0x0f}, {0x01, 0x02});
  cut.pop_back();
  EXPECT_REFUSED(with(v16(cut)), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(with({0x00}), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  Bytes after = v16(filter({0x55}, {}));
  after.push_back(0x00);
  EXPECT_REFUSED(with(after), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  /* An OID filtered twice is not refused: both must hold, which the client judges. */
  Bytes twice = filter({0x55, 0x1d, 0x25}, {});
  put(twice, filter({0x55, 0x1d, 0x25}, {}));
  EXPECT_EQ(with(v16(twice)).result, GTLS_OK);
}

TEST(CertRequest13, TheExtensionCapCounts) {
  GTLS_Limits l = limits();
  l.max_extensions = 2;
  EXPECT_EQ(parse13(req13({}, {sig_ext(), ext(0x1a1a, {})}), l).result, GTLS_OK);
  EXPECT_REFUSED(parse13(req13({}, {sig_ext(), ext(0x1a1a, {}), ext(0x2a2a, {})}), l), GTLS_ERR_LIMIT,
      GTLS_ALERT_DECODE_ERROR);
}

TEST(CertRequest13, EveryTruncationAndAnyTrailingByteIsRefused) {
  Bytes whole = req13(kCtx, {sig_ext(), ext(GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, schemes(1)),
                                ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list({name("A"), name("B")}))),
                                ext(GTLS_EXT_OID_FILTERS, v16(filter({0x55, 0x1d, 0x0f}, {0x03, 0x02, 0x05, 0xa0})))});
  ASSERT_EQ(parse13(whole).result, GTLS_OK);
  for (size_t n = 0; n < whole.size(); n++) {
    SCOPED_TRACE(n);
    EXPECT_REFUSED(parse13(Bytes(whole.begin(), whole.begin() + static_cast<long>(n))), GTLS_ERR_CORRUPT,
        GTLS_ALERT_DECODE_ERROR);
  }
  whole.push_back(0);
  EXPECT_REFUSED(parse13(whole), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
}

TEST(CertRequest13, NothingIsWrittenOnARefusalAndTheAlertMayBeLeftOut) {
  GTLS_Limits l = limits();
  GTLS_CertRequest cr;
  std::memset(&cr, 0x5a, sizeof cr);
  GTLS_CertRequest before = cr;
  Bytes bad = req13({}, {ext(0x1a1a, {})});
  EXPECT_EQ(gtls_msg_parse_certificate_request(bad.data(), bad.size(), &l, &cr, nullptr), GTLS_ERR_PROTOCOL);
  EXPECT_EQ(std::memcmp(&cr, &before, sizeof cr), 0);
  bad = req13({}, {sig_ext(), ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16({0x00, 0x01, 0x30}))});
  EXPECT_EQ(gtls_msg_parse_certificate_request12(bad.data(), bad.size(), &l, &cr, nullptr), GTLS_ERR_CORRUPT);
  EXPECT_EQ(std::memcmp(&cr, &before, sizeof cr), 0);
}

/* ------------------------------------------------------------- the limits */

/* Each cap: a list at the cap passes, one past it is refused, and the same
 * list passes again when only that cap is raised, so it was that cap. */

TEST(CertRequestLimits, MaxCaNamesBoundsTheListInEitherVersion) {
  GTLS_Limits l = limits();
  ASSERT_EQ(l.max_ca_names, 1024u);
  for (size_t cap : {static_cast<size_t>(3), static_cast<size_t>(1024)}) {
    SCOPED_TRACE(cap);
    l.max_ca_names = static_cast<uint32_t>(cap);
    std::vector<Bytes> at(cap, name("A"));
    std::vector<Bytes> past(cap + 1, name("A"));
    Bytes ok13 = req13({}, {sig_ext(), ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list(at)))});
    Bytes over13 = req13({}, {sig_ext(), ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list(past)))});
    Bytes ok12 = req12({1}, schemes(1), dn_list(at));
    Bytes over12 = req12({1}, schemes(1), dn_list(past));
    Parsed p = parse13(ok13, l);
    ASSERT_EQ(p.result, GTLS_OK);
    EXPECT_EQ(p.cr.authority_count, cap);
    EXPECT_EQ(authorities_of(p.cr).size(), cap);
    EXPECT_REFUSED(parse13(over13, l), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
    p = parse12(ok12, l);
    ASSERT_EQ(p.result, GTLS_OK);
    EXPECT_EQ(p.cr.authority_count, cap);
    EXPECT_REFUSED(parse12(over12, l), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
    GTLS_Limits raised = l;
    raised.max_ca_names = static_cast<uint32_t>(cap + 1);
    EXPECT_EQ(parse13(over13, raised).result, GTLS_OK);
    EXPECT_EQ(parse12(over12, raised).result, GTLS_OK);
  }
}

TEST(CertRequestLimits, MaxCaNameBytesBoundsEachNameInEitherVersion) {
  GTLS_Limits l = limits();
  ASSERT_EQ(l.max_ca_name_bytes, 4096u);
  for (size_t cap : {static_cast<size_t>(40), static_cast<size_t>(4096)}) {
    SCOPED_TRACE(cap);
    l.max_ca_name_bytes = static_cast<uint32_t>(cap);
    Bytes at = name_of_size(cap);
    Bytes past = name_of_size(cap + 1);
    ASSERT_EQ(at.size(), cap);
    ASSERT_EQ(past.size(), cap + 1);
    Bytes ok13 = req13({}, {sig_ext(), ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list({name("A"), at})))});
    Bytes over13 = req13({}, {sig_ext(), ext(GTLS_EXT_CERTIFICATE_AUTHORITIES, v16(dn_list({name("A"), past})))});
    EXPECT_EQ(parse13(ok13, l).result, GTLS_OK);
    EXPECT_REFUSED(parse13(over13, l), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
    EXPECT_EQ(parse12(req12({64}, schemes(1), dn_list({at})), l).result, GTLS_OK);
    EXPECT_REFUSED(parse12(req12({64}, schemes(1), dn_list({past})), l), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
    GTLS_Limits raised = l;
    raised.max_ca_name_bytes = static_cast<uint32_t>(cap + 1);
    EXPECT_EQ(parse13(over13, raised).result, GTLS_OK);
    EXPECT_EQ(parse12(req12({64}, schemes(1), dn_list({past})), raised).result, GTLS_OK);
  }
}

TEST(CertRequestLimits, MaxOidFiltersBoundsTheFilters) {
  GTLS_Limits l = limits();
  ASSERT_EQ(l.max_oid_filters, 32u);
  for (size_t cap : {static_cast<size_t>(2), static_cast<size_t>(32)}) {
    SCOPED_TRACE(cap);
    l.max_oid_filters = static_cast<uint32_t>(cap);
    Bytes at, past;
    for (size_t i = 0; i < cap; i++) {
      put(at, filter({0x55, 0x1d, 0x0f}, {}));
    }
    past = at;
    put(past, filter({0x55, 0x1d, 0x25}, {}));
    Parsed p = parse13(req13({}, {sig_ext(), ext(GTLS_EXT_OID_FILTERS, v16(at))}), l);
    ASSERT_EQ(p.result, GTLS_OK);
    EXPECT_EQ(p.cr.filter_count, cap);
    Bytes over = req13({}, {sig_ext(), ext(GTLS_EXT_OID_FILTERS, v16(past))});
    EXPECT_REFUSED(parse13(over, l), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
    GTLS_Limits raised = l;
    raised.max_oid_filters = static_cast<uint32_t>(cap + 1);
    EXPECT_EQ(parse13(over, raised).result, GTLS_OK);
  }
}

/* ------------------------------------------------------------ TLS 1.2 parse */

TEST(CertRequest12, TypesSchemesAndNamesAreRead) {
  const Bytes a = name("Issuing CA");
  Bytes sigs;
  put16(sigs, 0x0401);
  put16(sigs, 0x0403);
  put16(sigs, 0x0807);
  Parsed p = parse12(req12({GTLS_CERT_TYPE_RSA_SIGN, GTLS_CERT_TYPE_ECDSA_SIGN, 2}, v16(sigs), dn_list({a})));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_EQ(p.alert, 0xffffu);
  EXPECT_TRUE(p.cr.tls12);
  EXPECT_EQ(Bytes(p.cr.cert_types, p.cr.cert_types + p.cr.cert_type_count), (Bytes{1, 64, 2}));
  ASSERT_EQ(p.cr.sig_alg_count, 3u);
  EXPECT_EQ(p.cr.sig_algs[2], 0x0807);
  EXPECT_TRUE(p.cr.has_authorities);
  EXPECT_EQ(authorities_of(p.cr), std::vector<Bytes>{a});
  EXPECT_EQ(p.cr.context_len, 0u);
  EXPECT_FALSE(p.cr.has_sig_algs_cert);
  EXPECT_FALSE(p.cr.has_filters);
}

TEST(CertRequest12, AnEmptyNameListIsAllowedAndIsStillAList) {
  Parsed p = parse12(req12({1}, schemes(1), {}));
  ASSERT_EQ(p.result, GTLS_OK);
  EXPECT_TRUE(p.cr.has_authorities);
  EXPECT_EQ(p.cr.authority_count, 0u);
  EXPECT_TRUE(authorities_of(p.cr).empty());
}

TEST(CertRequest12, EachShapeRuleIsADecodeError) {
  EXPECT_REFUSED(parse12(req12({}, schemes(1), {})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(parse12(req12({1}, v16({}), {})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(parse12(req12({1}, v16({0x04, 0x01, 0x04}), {})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(parse12(req12({1}, schemes(1), {0x00, 0x00})), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(parse12(req12({1}, schemes(1), dn_list({{0x04, 0x00}})), limits()), GTLS_ERR_CORRUPT,
      GTLS_ALERT_DECODE_ERROR);
  EXPECT_REFUSED(parse12(req12({1}, schemes(GTLS_CH_LIST_MAX + 1), {})), GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);
  EXPECT_EQ(parse12(req12({1}, schemes(GTLS_CH_LIST_MAX), {})).result, GTLS_OK);
  Bytes whole = req12({1, 64}, schemes(2), dn_list({name("A"), name("B")}));
  ASSERT_EQ(parse12(whole).result, GTLS_OK);
  for (size_t n = 0; n < whole.size(); n++) {
    SCOPED_TRACE(n);
    EXPECT_REFUSED(parse12(Bytes(whole.begin(), whole.begin() + static_cast<long>(n))), GTLS_ERR_CORRUPT,
        GTLS_ALERT_DECODE_ERROR);
  }
  whole.push_back(0);
  EXPECT_REFUSED(parse12(whole), GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR);
}

/* --------------------------------------------------------------- builders */

namespace {

const GCERT_SigScheme kSigs[] = {GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_RSA_PSS_SHA256,
    GCERT_SIG_ED25519};
const GCERT_SigScheme kSigsCert[] = {GCERT_SIG_RSA_PKCS1_SHA256};

}  // namespace

TEST(CertRequestBuilder, ATls13RequestIsTheBytesTheRfcLaysOut) {
  GTLS_CertRequestParams p;
  std::memset(&p, 0, sizeof p);
  p.sig_algs = kSigs;
  p.sig_alg_count = 1;
  /* 0d, length 11; empty context; extensions (8): signature_algorithms (13), 4 bytes: a list of one */
  EXPECT_EQ(to_hex(built(gtls_msg_build_certificate_request, p)), "0d00000b000008000d000400020403");
}

TEST(CertRequestBuilder, ATls13RequestParsesBackToWhatItWasBuiltFrom) {
  const Bytes a = name("Root A");
  const Bytes b = name("Root B");
  const unsigned char * names[] = {a.data(), b.data()};
  const size_t lens[] = {a.size(), b.size()};
  GTLS_CertRequestParams p;
  std::memset(&p, 0, sizeof p);
  p.context = kCtx.data();
  p.context_len = kCtx.size();
  p.sig_algs = kSigs;
  p.sig_alg_count = 3;
  p.sig_algs_cert = kSigsCert;
  p.sig_alg_cert_count = 1;
  p.authorities = names;
  p.authority_lens = lens;
  p.authority_count = 2;
  Bytes m = built(gtls_msg_build_certificate_request, p);
  ASSERT_GE(m.size(), 4u);
  EXPECT_EQ(m[0], GTLS_HS_CERTIFICATE_REQUEST);
  EXPECT_EQ((static_cast<size_t>(m[1]) << 16) | (static_cast<size_t>(m[2]) << 8) | m[3], m.size() - 4);
  Parsed q = parse13(Bytes(m.begin() + 4, m.end()));
  ASSERT_EQ(q.result, GTLS_OK);
  EXPECT_EQ(Bytes(q.cr.context, q.cr.context + q.cr.context_len), kCtx);
  ASSERT_EQ(q.cr.sig_alg_count, 3u);
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(q.cr.sig_algs[i], static_cast<uint16_t>(kSigs[i]));
  }
  ASSERT_TRUE(q.cr.has_sig_algs_cert);
  EXPECT_EQ(q.cr.sig_algs_cert[0], static_cast<uint16_t>(GCERT_SIG_RSA_PKCS1_SHA256));
  EXPECT_EQ(authorities_of(q.cr), (std::vector<Bytes>{a, b}));
  EXPECT_FALSE(q.cr.has_filters) << "oid_filters is never sent";
  /* Without the optional lists, neither extension is written. */
  p.sig_algs_cert = nullptr;
  p.sig_alg_cert_count = 0;
  p.authority_count = 0;
  p.authorities = nullptr;
  m = built(gtls_msg_build_certificate_request, p);
  q = parse13(Bytes(m.begin() + 4, m.end()));
  ASSERT_EQ(q.result, GTLS_OK);
  EXPECT_FALSE(q.cr.has_sig_algs_cert);
  EXPECT_FALSE(q.cr.has_authorities);
}

TEST(CertRequestBuilder, ATls12RequestIsTheBytesTheRfcLaysOutAndParsesBack) {
  const Bytes a = name("A");
  const unsigned char * names[] = {a.data()};
  const size_t lens[] = {a.size()};
  const unsigned char types[] = {GTLS_CERT_TYPE_RSA_SIGN, GTLS_CERT_TYPE_ECDSA_SIGN};
  GTLS_CertRequestParams p;
  std::memset(&p, 0, sizeof p);
  p.cert_types = types;
  p.cert_type_count = 2;
  p.sig_algs = kSigs;
  p.sig_alg_count = 1;
  /* types {1, 64}; one scheme; an empty name list, still written */
  EXPECT_EQ(to_hex(built(gtls_msg_build_certificate_request12, p)), "0d000009020140000204030000");
  p.sig_alg_count = 3;
  p.authorities = names;
  p.authority_lens = lens;
  p.authority_count = 1;
  Bytes m = built(gtls_msg_build_certificate_request12, p);
  Parsed q = parse12(Bytes(m.begin() + 4, m.end()));
  ASSERT_EQ(q.result, GTLS_OK);
  EXPECT_EQ(Bytes(q.cr.cert_types, q.cr.cert_types + q.cr.cert_type_count), (Bytes{1, 64}));
  ASSERT_EQ(q.cr.sig_alg_count, 3u);
  EXPECT_EQ(q.cr.sig_algs[2], static_cast<uint16_t>(GCERT_SIG_ED25519));
  EXPECT_EQ(authorities_of(q.cr), std::vector<Bytes>{a});
}

TEST(CertRequestBuilder, AnArgumentTheMessageNeedsIsRefusedAndAListTooLongIsALimit) {
  const Bytes a = name("A");
  const Bytes not_a_name = {0x04, 0x01, 0x41};
  const unsigned char types[] = {1};
  const Bytes ctx256(256, 1);
  GTLS_CertRequestParams base;
  std::memset(&base, 0, sizeof base);
  base.sig_algs = kSigs;
  base.sig_alg_count = 1;
  for (auto fn : {gtls_msg_build_certificate_request, gtls_msg_build_certificate_request12}) {
    const bool v12 = fn == gtls_msg_build_certificate_request12;
    GTLS_CertRequestParams b0 = base;
    if (v12) {
      b0.cert_types = types;
      b0.cert_type_count = 1;
    }
    built(fn, b0, GTLS_OK);
    GTLS_CertRequestParams p = b0;
    p.sig_alg_count = 0;
    built(fn, p, GTLS_ERR_INVALID);
    p = b0;
    p.sig_algs = nullptr;
    built(fn, p, GTLS_ERR_INVALID);
    /* Each name: present (NULL with a length is refused for the pointer
     * alone), not empty (below), a DER Name. */
    for (const unsigned char * second : {static_cast<const unsigned char *>(nullptr), not_a_name.data()}) {
      const unsigned char * names[] = {a.data(), second};
      const size_t lens[] = {a.size(), second == nullptr ? size_t{1} : not_a_name.size()};
      p = b0;
      p.authorities = names;
      p.authority_lens = lens;
      p.authority_count = 1;
      built(fn, p, GTLS_OK);
      p.authority_count = 2;
      built(fn, p, GTLS_ERR_INVALID);
    }
    {
      const unsigned char * names[] = {a.data(), a.data()};
      const size_t lens[] = {a.size(), 0};
      p = b0;
      p.authorities = names;
      p.authority_lens = lens;
      p.authority_count = 2; /* the second present, and empty */
      built(fn, p, GTLS_ERR_INVALID);
      p.authority_count = 1;
      p.authority_lens = nullptr;
      built(fn, p, GTLS_ERR_INVALID);
    }
    p = b0;
    p.authority_count = 1; /* names NULL */
    built(fn, p, GTLS_ERR_INVALID);
    /* A signature list holds what a parser here reads: GTLS_CH_LIST_MAX. */
    const std::vector<GCERT_SigScheme> cap(GTLS_CH_LIST_MAX, GCERT_SIG_ED25519);
    const std::vector<GCERT_SigScheme> past(GTLS_CH_LIST_MAX + 1, GCERT_SIG_ED25519);
    p = b0;
    p.sig_algs = cap.data();
    p.sig_alg_count = cap.size();
    Bytes m = built(fn, p);
    Parsed q = v12 ? parse12(Bytes(m.begin() + 4, m.end())) : parse13(Bytes(m.begin() + 4, m.end()));
    ASSERT_EQ(q.result, GTLS_OK);
    EXPECT_EQ(q.cr.sig_alg_count, size_t{GTLS_CH_LIST_MAX});
    p.sig_algs = past.data();
    p.sig_alg_count = past.size();
    built(fn, p, GTLS_ERR_LIMIT);
    EXPECT_EQ(fn(nullptr, nullptr), GTLS_ERR_INVALID);
  }
  const std::vector<GCERT_SigScheme> cap(GTLS_CH_LIST_MAX, GCERT_SIG_ED25519);
  const std::vector<GCERT_SigScheme> past(GTLS_CH_LIST_MAX + 1, GCERT_SIG_ED25519);
  GTLS_CertRequestParams p = base;
  p.sig_algs_cert = cap.data();
  p.sig_alg_cert_count = cap.size();
  built(gtls_msg_build_certificate_request, p, GTLS_OK);
  p.sig_algs_cert = past.data();
  p.sig_alg_cert_count = past.size();
  built(gtls_msg_build_certificate_request, p, GTLS_ERR_LIMIT);
  p = base;
  p.context = ctx256.data();
  p.context_len = 255;
  built(gtls_msg_build_certificate_request, p, GTLS_OK);
  p.context_len = 256;
  built(gtls_msg_build_certificate_request, p, GTLS_ERR_INVALID);
  p.context = nullptr;
  p.context_len = 1;
  built(gtls_msg_build_certificate_request, p, GTLS_ERR_INVALID);
  p = base;
  p.sig_alg_cert_count = 1; /* list NULL */
  built(gtls_msg_build_certificate_request, p, GTLS_ERR_INVALID);
  /* A field of the other version is refused, never dropped. */
  p = base;
  p.cert_types = types;
  p.cert_type_count = 1;
  built(gtls_msg_build_certificate_request, p, GTLS_ERR_INVALID);
  built(gtls_msg_build_certificate_request12, p, GTLS_OK);
  p.context = ctx256.data();
  p.context_len = 1;
  built(gtls_msg_build_certificate_request12, p, GTLS_ERR_INVALID);
  p.context = nullptr;
  p.context_len = 0;
  p.sig_algs_cert = kSigsCert;
  p.sig_alg_cert_count = 1;
  built(gtls_msg_build_certificate_request12, p, GTLS_ERR_INVALID);
  p = base;
  p.cert_types = types;
  p.cert_type_count = 0;
  built(gtls_msg_build_certificate_request12, p, GTLS_ERR_INVALID);
  p.cert_type_count = 256;
  built(gtls_msg_build_certificate_request12, p, GTLS_ERR_INVALID);
  p.cert_types = nullptr;
  p.cert_type_count = 1;
  built(gtls_msg_build_certificate_request12, p, GTLS_ERR_INVALID);
  /* Two names of 40000 bytes: past what the list's length can say. */
  const Bytes big = name_of_size(40000);
  const unsigned char * two[] = {big.data(), big.data()};
  const size_t two_lens[] = {big.size(), big.size()};
  for (auto fn : {gtls_msg_build_certificate_request, gtls_msg_build_certificate_request12}) {
    p = base;
    if (fn == gtls_msg_build_certificate_request12) {
      p.cert_types = types;
      p.cert_type_count = 1;
    }
    p.authorities = two;
    p.authority_lens = two_lens;
    p.authority_count = 1;
    built(fn, p, GTLS_OK);
    p.authority_count = 2;
    built(fn, p, GTLS_ERR_LIMIT);
  }
}

TEST(CertRequestBuilder, TheWalkersStopAtAnEntryThatDoesNotFit) {
  /* A request the parser did not produce: each walker returns 0, never a view past its list. */
  const Bytes dns = {0x00, 0x05, 0x30, 0x00}; /* says 5, holds 2 */
  const Bytes one = {0x00};
  GTLS_CertRequest cr;
  std::memset(&cr, 0, sizeof cr);
  cr.authorities = dns.data();
  cr.authorities_len = dns.size();
  size_t off = 0;
  const unsigned char * dn = nullptr;
  size_t dn_len = 0;
  EXPECT_EQ(gtls_msg_cr_authority_next(&cr, &off, &dn, &dn_len), 0);
  cr.authorities_len = 1;
  EXPECT_EQ(gtls_msg_cr_authority_next(&cr, &off, &dn, &dn_len), 0);
  off = 7; /* past the end */
  EXPECT_EQ(gtls_msg_cr_authority_next(&cr, &off, &dn, &dn_len), 0);
  const unsigned char * oid = nullptr;
  const unsigned char * values = nullptr;
  size_t oid_len = 0;
  size_t values_len = 0;
  const Bytes f_oid = {0x03, 0x2a, 0x03, 0x04, 0x00}; /* OID of 3, then one byte of the values' length */
  const Bytes f_values = {0x01, 0x2a, 0x00, 0x04, 0x01}; /* values say 4, hold 1 */
  const Bytes f_ok = {0x01, 0x2a, 0x00, 0x01, 0x07};
  for (const Bytes * f : {&one, &f_oid, &f_values}) {
    cr.filters = f->data();
    cr.filters_len = f->size();
    off = 0;
    EXPECT_EQ(gtls_msg_cr_filter_next(&cr, &off, &oid, &oid_len, &values, &values_len), 0);
    EXPECT_EQ(off, 0u);
  }
  cr.filters = f_ok.data();
  cr.filters_len = f_ok.size();
  off = 0;
  ASSERT_EQ(gtls_msg_cr_filter_next(&cr, &off, &oid, &oid_len, &values, &values_len), 1);
  EXPECT_EQ(oid_len, 1u);
  EXPECT_EQ(values_len, 1u);
  EXPECT_EQ(values[0], 0x07);
  EXPECT_EQ(off, f_ok.size());
  EXPECT_EQ(gtls_msg_cr_filter_next(&cr, &off, &oid, &oid_len, &values, &values_len), 0);
  off = 9;
  EXPECT_EQ(gtls_msg_cr_filter_next(&cr, &off, &oid, &oid_len, &values, &values_len), 0);
}

/* ------------------------------------------------------------ Certificate */

TEST(CertificateWithContext, ItEchoesTheContextAndMayBeEmpty) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 16);
  ASSERT_EQ(gtls_msg_build_certificate_ctx(kCtx.data(), kCtx.size(), nullptr, nullptr, 0, &b), GTLS_OK);
  /* 0b, length 7: the context, an empty certificate_list */
  EXPECT_EQ(to_hex(Bytes(b.data, b.data + b.len)), "0b00000703aabbcc000000");
  GTLS_CertificateMsg c;
  GTLS_Limits l = limits();
  ASSERT_EQ(gtls_msg_parse_certificate(b.data + 4, b.len - 4, &l, &c), GTLS_OK);
  EXPECT_EQ(c.count, 0u);
  EXPECT_EQ(Bytes(c.context, c.context + c.context_len), kCtx);
  gtls_buf_free(&b);

  const Bytes der = {0x30, 0x03, 0x02, 0x01, 0x07};
  const unsigned char * ders[] = {der.data(), der.data()};
  const size_t lens[] = {der.size(), der.size()};
  gtls_buf_init(&b, nullptr, 1u << 16);
  ASSERT_EQ(gtls_msg_build_certificate_ctx(kCtx.data(), kCtx.size(), ders, lens, 2, &b), GTLS_OK);
  ASSERT_EQ(gtls_msg_parse_certificate(b.data + 4, b.len - 4, &l, &c), GTLS_OK);
  EXPECT_EQ(c.count, 2u);
  EXPECT_EQ(Bytes(c.context, c.context + c.context_len), kCtx);
  EXPECT_EQ(Bytes(c.der[1], c.der[1] + c.der_len[1]), der);
  EXPECT_FALSE(c.has_entry_extensions);
  gtls_buf_free(&b);

  /* The server's builder is the same with an empty context, and never empty. */
  Bytes a, s;
  gtls_buf_init(&b, nullptr, 1u << 16);
  ASSERT_EQ(gtls_msg_build_certificate_ctx(nullptr, 0, ders, lens, 1, &b), GTLS_OK);
  a.assign(b.data, b.data + b.len);
  gtls_buf_free(&b);
  gtls_buf_init(&b, nullptr, 1u << 16);
  ASSERT_EQ(gtls_msg_build_certificate(ders, lens, 1, &b), GTLS_OK);
  s.assign(b.data, b.data + b.len);
  EXPECT_EQ(a, s);
  EXPECT_EQ(gtls_msg_build_certificate(ders, lens, 0, &b), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

TEST(CertificateWithContext, ItsArgumentsAreChecked) {
  const Bytes der = {0x30, 0x00};
  const unsigned char * ders[GTLS_CERT_MAX + 1];
  size_t lens[GTLS_CERT_MAX + 1];
  for (size_t i = 0; i <= GTLS_CERT_MAX; i++) {
    ders[i] = der.data();
    lens[i] = der.size();
  }
  const Bytes ctx(256, 2);
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 16);
  EXPECT_EQ(gtls_msg_build_certificate_ctx(ctx.data(), 256, ders, lens, 1, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_certificate_ctx(nullptr, 1, ders, lens, 1, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_certificate_ctx(ctx.data(), 255, ders, lens, GTLS_CERT_MAX + 1, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_certificate_ctx(nullptr, 0, nullptr, lens, 1, &b), GTLS_ERR_INVALID);
  lens[1] = 0;
  EXPECT_EQ(gtls_msg_build_certificate_ctx(nullptr, 0, ders, lens, 2, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(b.len, 0u) << "nothing is written for a refused argument";
  EXPECT_EQ(gtls_msg_build_certificate_ctx(ctx.data(), 255, ders, lens, 1, &b), GTLS_OK);
  EXPECT_EQ(gtls_msg_build_certificate_ctx(nullptr, 0, nullptr, nullptr, 0, nullptr), GTLS_ERR_INVALID);
  gtls_buf_free(&b);
}

TEST(Certificate12Client, TheEmptyAnswerIsBuiltAndAServerReadsIt) {
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 16);
  EXPECT_EQ(gtls_msg_build_certificate12(nullptr, nullptr, 0, &b), GTLS_ERR_INVALID)
      << "a server's Certificate is never empty";
  EXPECT_EQ(b.len, 0u);
  ASSERT_EQ(gtls_msg_build_client_certificate12(nullptr, nullptr, 0, &b), GTLS_OK);
  EXPECT_EQ(to_hex(Bytes(b.data, b.data + b.len)), "0b000003000000");
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  std::memset(&c, 0x5a, sizeof c);
  ASSERT_EQ(gtls_msg_parse_client_certificate12(b.data + 4, b.len - 4, &l, &c), GTLS_OK);
  EXPECT_EQ(c.count, 0u);
  EXPECT_EQ(c.context_len, 0u);
  /* A server's Certificate is still never empty. */
  EXPECT_EQ(gtls_msg_parse_certificate12(b.data + 4, b.len - 4, &l, &c), GTLS_ERR_CORRUPT);
  gtls_buf_free(&b);
  const unsigned char * ders[GTLS_CERT_MAX + 1] = {};
  size_t lens[GTLS_CERT_MAX + 1] = {};
  EXPECT_EQ(gtls_msg_build_client_certificate12(ders, lens, GTLS_CERT_MAX + 1, &b), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_msg_build_client_certificate12(ders, lens, 1, &b), GTLS_ERR_INVALID) << "an empty certificate";
}

TEST(Certificate12Client, AClientsChainIsReadUnderTheSameCapsAsAServers) {
  const Bytes der = {0x30, 0x03, 0x02, 0x01, 0x07};
  const unsigned char * ders[3] = {der.data(), der.data(), der.data()};
  const size_t lens[3] = {der.size(), der.size(), der.size()};
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 16);
  ASSERT_EQ(gtls_msg_build_client_certificate12(ders, lens, 3, &b), GTLS_OK);
  GTLS_Limits l = limits();
  GTLS_CertificateMsg c;
  ASSERT_EQ(gtls_msg_parse_client_certificate12(b.data + 4, b.len - 4, &l, &c), GTLS_OK);
  EXPECT_EQ(c.count, 3u);
  l.max_certificates = 2;
  EXPECT_EQ(gtls_msg_parse_client_certificate12(b.data + 4, b.len - 4, &l, &c), GTLS_ERR_LIMIT);
  l = limits();
  l.max_certificate_bytes = 4;
  EXPECT_EQ(gtls_msg_parse_client_certificate12(b.data + 4, b.len - 4, &l, &c), GTLS_ERR_LIMIT);
  l = limits();
  for (size_t n = 0; n + 4 < b.len; n++) {
    EXPECT_EQ(gtls_msg_parse_client_certificate12(b.data + 4, n, &l, &c), GTLS_ERR_CORRUPT) << n;
  }
  Bytes empty_cert = {0x00, 0x00, 0x03, 0x00, 0x00, 0x00};
  EXPECT_EQ(gtls_msg_parse_client_certificate12(empty_cert.data(), empty_cert.size(), &l, &c), GTLS_ERR_CORRUPT);
  Bytes trailing = {0x00, 0x00, 0x00, 0x00};
  EXPECT_EQ(gtls_msg_parse_client_certificate12(trailing.data(), trailing.size(), &l, &c), GTLS_ERR_CORRUPT);
  gtls_buf_free(&b);
}

/* ---------------------------------------------------- post_handshake_auth */

namespace {

GTLS_HelloParams hello() {
  static const GTLS_Suite suites[] = {GTLS_SUITE_AES_128_GCM_SHA256};
  static const GTLS_Tls12Suite suites12[] = {GTLS_TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256};
  static const GTLS_Group groups[] = {GTLS_GROUP_X25519};
  static const GCERT_SigScheme sigs[] = {GCERT_SIG_ED25519};
  GTLS_HelloParams p;
  std::memset(&p, 0, sizeof p);
  p.versions = GTLS_VERSION_TLS13;
  p.suites = suites;
  p.suite_count = 1;
  p.tls12_suites = suites12;
  p.tls12_suite_count = 1;
  p.groups = groups;
  p.group_count = 1;
  p.sig_algs = sigs;
  p.sig_alg_count = 1;
  p.share.group = GTLS_GROUP_X25519;
  p.share.pub_len = 32;
  return p;
}

}  // namespace

TEST(PostHandshakeAuth, AClientThatAsksOffersItEmptyBeforeThePadding) {
  for (unsigned versions : {GTLS_VERSION_TLS13, GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12}) {
    SCOPED_TRACE(versions);
    GTLS_HelloParams p = hello();
    p.versions = versions;
    GTLS_Buf b;
    gtls_buf_init(&b, nullptr, 1u << 16);
    ASSERT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
    GTLS_ClientHello h;
    GTLS_Limits l = limits();
    l.max_extensions = GTLS_EXT_MAX;
    ASSERT_EQ(gtls_msg_parse_client_hello(b.data + 4, b.len - 4, &l, &h), GTLS_OK);
    EXPECT_EQ(gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_POST_HANDSHAKE_AUTH), nullptr);
    gtls_buf_free(&b);

    p.post_handshake_auth = 1;
    gtls_buf_init(&b, nullptr, 1u << 16);
    ASSERT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
    ASSERT_EQ(gtls_msg_parse_client_hello(b.data + 4, b.len - 4, &l, &h), GTLS_OK);
    const GTLS_Ext * e = gtls_msg_find_ext(h.exts, h.ext_count, GTLS_EXT_POST_HANDSHAKE_AUTH);
    ASSERT_NE(e, nullptr);
    EXPECT_EQ(e->len, 0u);
    EXPECT_EQ(gtls_msg_parse_ch_post_handshake_auth(e), GTLS_OK);
    size_t at = static_cast<size_t>(e - h.exts);
    for (size_t i = at + 1; i < h.ext_count; i++) {
      EXPECT_TRUE(h.exts[i].type == GTLS_EXT_PADDING || h.exts[i].type == GTLS_EXT_PRE_SHARED_KEY)
          << "only padding and pre_shared_key come after it, not " << h.exts[i].type;
    }
    /* The second hello of a retry carries it unchanged. */
    GTLS_Buf r;
    gtls_buf_init(&r, nullptr, 1u << 16);
    ASSERT_EQ(gtls_msg_retry_client_hello(b.data, b.len, nullptr, nullptr, 0, &l, &r), GTLS_OK);
    GTLS_ClientHello h2;
    ASSERT_EQ(gtls_msg_parse_client_hello(r.data + 4, r.len - 4, &l, &h2), GTLS_OK);
    const GTLS_Ext * e2 = gtls_msg_find_ext(h2.exts, h2.ext_count, GTLS_EXT_POST_HANDSHAKE_AUTH);
    ASSERT_NE(e2, nullptr);
    EXPECT_EQ(e2->len, 0u);
    gtls_buf_free(&r);
    gtls_buf_free(&b);
  }
}

TEST(PostHandshakeAuth, ItNeedsTls13AndItsBodyIsEmpty) {
  GTLS_HelloParams p = hello();
  p.versions = GTLS_VERSION_TLS12;
  p.post_handshake_auth = 1;
  GTLS_Buf b;
  gtls_buf_init(&b, nullptr, 1u << 16);
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_ERR_INVALID);
  p.post_handshake_auth = 0;
  EXPECT_EQ(gtls_msg_build_client_hello(&p, &b), GTLS_OK);
  gtls_buf_free(&b);
  const unsigned char one = 0;
  GTLS_Ext e = {GTLS_EXT_POST_HANDSHAKE_AUTH, &one, 1};
  EXPECT_EQ(gtls_msg_parse_ch_post_handshake_auth(&e), GTLS_ERR_CORRUPT);
  e.len = 0;
  EXPECT_EQ(gtls_msg_parse_ch_post_handshake_auth(&e), GTLS_OK);
}

/* --------------------------------------------------------- raw transcript */

namespace {

bool holds(const unsigned char * p, size_t n, const Bytes & needle) {
  return n >= needle.size() && std::search(p, p + n, needle.begin(), needle.end()) != p + n;
}

/** Bytes held by @p a's live blocks. */
size_t live_bytes(const TestAlloc & a) {
  size_t n = 0;
  for (const auto & b : a.blocks) {
    n += b.second;
  }
  return n;
}

/** A handshake message of @p n bytes, every byte @p fill. */
Bytes message(size_t n, unsigned char fill) { return Bytes(n, fill); }

}  // namespace

TEST(RawTranscript, NotHeldItTakesNothingAndAllocatesNothing) {
  TestAlloc alloc;
  GTLS_RawTranscript t;
  gtls_raw_transcript_init(&t);
  Bytes m = message(100, 0x11);
  EXPECT_EQ(gtls_raw_transcript_append(&t, m.data(), m.size()), GTLS_OK);
  EXPECT_EQ(t.buf.len, 0u);
  EXPECT_EQ(alloc.count, 0);
  gtls_raw_transcript_end(&t);
  gtls_raw_transcript_end(&t); /* twice, and on one never held */
  gtls_raw_transcript_end(nullptr);
  EXPECT_EQ(gtls_raw_transcript_append(nullptr, m.data(), m.size()), GTLS_ERR_INVALID);
  EXPECT_EQ(gtls_raw_transcript_start(nullptr, &alloc.a, 10), GTLS_ERR_INVALID);
}

TEST(RawTranscript, ItKeepsTheMessagesInOrderUntilTheEnd) {
  TestAlloc alloc;
  GTLS_RawTranscript t;
  gtls_raw_transcript_init(&t);
  ASSERT_EQ(gtls_raw_transcript_start(&t, &alloc.a, 1u << 20), GTLS_OK);
  EXPECT_EQ(gtls_raw_transcript_start(&t, &alloc.a, 1u << 20), GTLS_ERR_INVALID) << "already held";
  Bytes all;
  for (unsigned i = 0; i < 20; i++) {
    Bytes m = message(37 + 50 * i, static_cast<unsigned char>(i + 1));
    ASSERT_EQ(gtls_raw_transcript_append(&t, m.data(), m.size()), GTLS_OK);
    put(all, m);
  }
  EXPECT_EQ(Bytes(t.buf.data, t.buf.data + t.buf.len), all);
  gtls_raw_transcript_end(&t);
  EXPECT_EQ(alloc.live, 0);
  EXPECT_FALSE(t.held);
  /* Ended, it is a no-op again, and it can be held anew. */
  EXPECT_EQ(gtls_raw_transcript_append(&t, all.data(), 10), GTLS_OK);
  EXPECT_EQ(alloc.live, 0);
  ASSERT_EQ(gtls_raw_transcript_start(&t, &alloc.a, 64), GTLS_OK);
  EXPECT_EQ(gtls_raw_transcript_append(&t, all.data(), 10), GTLS_OK);
  gtls_raw_transcript_end(&t);
  EXPECT_EQ(gtls_raw_transcript_start(nullptr, &alloc.a, 64), GTLS_ERR_INVALID);
}

TEST(RawTranscript, ItNeverHoldsMoreThanItsCapAndTheFirstRefusalSticks) {
  for (size_t cap : {static_cast<size_t>(100), static_cast<size_t>(5000)}) {
    SCOPED_TRACE(cap);
    TestAlloc alloc;
    GTLS_RawTranscript t;
    gtls_raw_transcript_init(&t);
    ASSERT_EQ(gtls_raw_transcript_start(&t, &alloc.a, cap), GTLS_OK);
    Bytes m = message(cap - 1, 0x22);
    ASSERT_EQ(gtls_raw_transcript_append(&t, m.data(), m.size()), GTLS_OK);
    ASSERT_EQ(gtls_raw_transcript_append(&t, m.data(), 1), GTLS_OK) << "exactly the cap";
    EXPECT_EQ(t.buf.len, cap);
    EXPECT_EQ(gtls_raw_transcript_append(&t, m.data(), 1), GTLS_ERR_LIMIT) << "one past the cap";
    EXPECT_EQ(t.buf.len, cap);
    EXPECT_EQ(gtls_raw_transcript_append(&t, m.data(), 0), GTLS_ERR_LIMIT) << "the refusal sticks";
    EXPECT_LE(live_bytes(alloc), cap) << "the memory held is bounded by the cap, not the input";
    gtls_raw_transcript_end(&t);
  }
}

TEST(RawTranscript, TheMemoryHeldDoesNotGrowWithWhatIsOffered) {
  /* Offer a little past the cap, then a hundred times the cap: the most held
   * at any point is the same, and is the cap. */
  size_t peak[2] = {0, 0};
  const size_t cap = 4096;
  for (int run = 0; run < 2; run++) {
    TestAlloc alloc;
    GTLS_RawTranscript t;
    gtls_raw_transcript_init(&t);
    ASSERT_EQ(gtls_raw_transcript_start(&t, &alloc.a, cap), GTLS_OK);
    Bytes m = message(97, 0x33);
    size_t offered = run == 0 ? cap + 97 : 100 * cap;
    for (size_t sent = 0; sent < offered; sent += m.size()) {
      (void)gtls_raw_transcript_append(&t, m.data(), m.size());
      peak[run] = std::max(peak[run], live_bytes(alloc));
    }
    gtls_raw_transcript_end(&t);
  }
  EXPECT_EQ(peak[0], peak[1]) << "a run offered " << 100 * cap << " bytes peaked at " << peak[1]
                              << " and one offered " << cap + 97 << " at " << peak[0];
  EXPECT_LE(peak[1], cap);
}

TEST(RawTranscript, EveryBlockItLetsGoOfIsWipedByAGrowthAndAtTheEnd) {
  TestAlloc alloc;
  const Bytes secret = message(40, 0x5c);
  int seen = 0;
  int frees = 0;
  alloc.on_free = [&](const unsigned char * p, size_t n) {
    frees++;
    seen += holds(p, n, secret) ? 1 : 0;
  };
  GTLS_RawTranscript t;
  gtls_raw_transcript_init(&t);
  ASSERT_EQ(gtls_raw_transcript_start(&t, &alloc.a, 1u << 20), GTLS_OK);
  ASSERT_EQ(gtls_raw_transcript_append(&t, secret.data(), secret.size()), GTLS_OK);
  Bytes filler = message(300, 0x01);
  for (int i = 0; i < 12; i++) {
    ASSERT_EQ(gtls_raw_transcript_append(&t, filler.data(), filler.size()), GTLS_OK);
  }
  EXPECT_GE(frees, 2) << "the appends grew the buffer, so blocks were let go of";
  gtls_raw_transcript_end(&t);
  EXPECT_GE(frees, 3);
  EXPECT_EQ(seen, 0) << "a freed block still held the transcript";
  EXPECT_EQ(alloc.live, 0);
}

TEST(RawTranscript, AFailedAllocationKeepsWhatIsHeldAndEveryAllocationCanFail) {
  const Bytes first = message(200, 0x6a);
  const Bytes rest = message(500, 0x6b);
  for (long n = 0;; n++) {
    SCOPED_TRACE(n);
    TestAlloc alloc;
    int seen = 0;
    alloc.on_free = [&](const unsigned char * p, size_t len) { seen += holds(p, len, Bytes(first.begin(), first.begin() + 64)) ? 1 : 0; };
    alloc.fail_at = n;
    GTLS_RawTranscript t;
    gtls_raw_transcript_init(&t);
    ASSERT_EQ(gtls_raw_transcript_start(&t, &alloc.a, 1u << 20), GTLS_OK);
    GTLS_Result r = gtls_raw_transcript_append(&t, first.data(), first.size());
    bool failed = r != GTLS_OK;
    for (int i = 0; i < 6; i++) {
      GTLS_Result s = gtls_raw_transcript_append(&t, rest.data(), rest.size());
      if (failed) {
        EXPECT_EQ(s, GTLS_ERR_OOM) << "the failure sticks";
      } else if (s != GTLS_OK) {
        EXPECT_EQ(s, GTLS_ERR_OOM);
        failed = true;
        /* What was held before the growth that failed is held still. */
        ASSERT_GE(t.buf.len, first.size());
        EXPECT_EQ(Bytes(t.buf.data, t.buf.data + first.size()), first);
      }
    }
    if (failed) {
      EXPECT_EQ(r == GTLS_OK || r == GTLS_ERR_OOM, true);
    }
    gtls_raw_transcript_end(&t);
    EXPECT_EQ(alloc.live, 0);
    EXPECT_EQ(seen, 0) << "a freed block held the transcript";
    if (!failed) {
      EXPECT_GE(n, alloc.count) << "the index passed every allocation, and none failed";
      break;
    }
    ASSERT_LT(n, 64) << "the sweep did not end";
  }
}

/* ------------------------------------------------------------ fuzz seeds */

namespace {

Bytes seed(const std::string & name) {
  std::ifstream in(data_dir() + "/../fuzz/corpus/msg/seed-" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

}  // namespace

/* A seed that does not parse would start the fuzzer outside what it is for:
 * each reaches the parse it is named for, with the verdict it is named for. */
TEST(CertRequestSeeds, EachSeedReachesItsParse) {
  struct Case {
    const char * name;
    bool tls12;
    GTLS_Result want;
    unsigned alert;
  } cases[] = {
      {"certificate-request", false, GTLS_OK, 0xffff},
      {"certificate-request-minimal", false, GTLS_OK, 0xffff},
      {"certificate-request-small-caps", false, GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR},
      {"certificate-request-no-signature-algorithms", false, GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION},
      {"certificate-request-forbidden-extension", false, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER},
      {"certificate-request-status-request-body", false, GTLS_ERR_CORRUPT, GTLS_ALERT_DECODE_ERROR},
      {"certificate-request12", true, GTLS_OK, 0xffff},
      {"certificate-request12-bytewise", true, GTLS_OK, 0xffff},
      {"certificate-request12-no-names", true, GTLS_OK, 0xffff},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.name);
    Bytes b = seed(c.name);
    ASSERT_FALSE(b.empty());
    EXPECT_EQ(b[0] & 15u, c.tls12 ? 15u : 14u);
    /* The limits msg_one takes from the options byte. */
    GTLS_Limits l = limits();
    l.max_extensions = 1u + ((b[0] >> 4) & 15u);
    l.max_ca_names = 1u + ((b[0] >> 4) & 7u);
    l.max_ca_name_bytes = 16u << ((b[0] >> 5) & 7u);
    l.max_oid_filters = 1u + ((b[0] >> 4) & 15u);
    Parsed p = c.tls12 ? parse12(Bytes(b.begin() + 1, b.end()), l) : parse13(Bytes(b.begin() + 1, b.end()), l);
    EXPECT_EQ(p.result, c.want);
    EXPECT_EQ(p.alert, c.alert);
  }
  GTLS_Limits l = limits();
  GTLS_CertificateMsg m;
  for (const char * name : {"certificate-with-context", "certificate-empty-with-context"}) {
    Bytes b = seed(name);
    ASSERT_EQ(gtls_msg_parse_certificate(b.data() + 1, b.size() - 1, &l, &m), GTLS_OK) << name;
    EXPECT_EQ(m.context_len, 3u);
  }
  for (const char * name : {"certificate12-client", "certificate12-client-empty"}) {
    Bytes b = seed(name);
    ASSERT_EQ(gtls_msg_parse_client_certificate12(b.data() + 1, b.size() - 1, &l, &m), GTLS_OK) << name;
  }
  EXPECT_EQ(seed("post-handshake-auth").size(), 1u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
