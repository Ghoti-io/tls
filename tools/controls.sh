#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io TLS.
#
# Ghoti.io TLS is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# The checks listed in plants() below are each removed, one at a time, and the
# test that is meant to catch the absence must start failing. Those are the
# ones planted, not every check in the library. A control that does not fail
# means the test accepts the very thing the check was there to refuse.
#
#   PREFIX=/path/to/prefix tools/controls.sh [name...]
#   tools/controls.sh --anchors
#
# It is incremental, because a full copy-and-build per plant took minutes and
# made the committed gate too slow to run:
#
#   1. The tree is copied once into a scratch directory and the test binaries
#      the plants name are built once, against PREFIX.
#   2. Each distinct test (binary, filter, memory checker) is run unplanted
#      once. A failure there is the build's, and every plant that uses it is
#      reported as nothing measured.
#   3. A plant changes the one source file in the scratch copy, rebuilds the
#      one object that changed and relinks the one test binary it runs, runs
#      the test, and puts the file and its pristine object back. The next
#      plant therefore starts from a state that was built from the real source.
#
# The result of each plant is one of: caught (the test fails with the check
# removed), SURVIVED (it passes), or ERROR (the baseline fails, the text does
# not apply exactly once, the planted copy does not build, the test runs for
# more than $CONTROLS_TIMEOUT seconds (600 by default), it dies of a signal outside a matching test, or
# it exits non-zero without any gtest test reporting FAILED, or only one outside
# the plant's filter does: a broken scratch tree must not be credited with a
# catch, so a hang is an ERROR, never a failed test; a crash is a catch only when the last test gtest announced with [ RUN ] never reported and it matches the plant's filter or expect, and is printed as caught by crash in that test). A caught plant
# prints the test that caught it. The exit status is non-zero for
# any SURVIVED or ERROR, and the last line says how many of each and how long
# it took. CONTROLS_VERBOSE=N prints the first N failure lines of each caught plant.

set -u

root=$(cd "$(dirname "$0")/.." && pwd)
start=$(date +%s)

# name, file, text removed, text put in its place, test binary; tab-separated
# (a bar is part of the text a plant removes). Three optional fields follow: a
# gtest filter, and "valgrind" to run the filtered test under Valgrind; and a
# last one, a gtest name glob that must be among the tests that fail (the
# filter, when there is one, is the default), for a plant that runs a whole
# binary. "valgrind" is for a check whose removal changes no result but lets the code read
# past the end of its input (a later check refuses what was read), which only a
# memory checker sees.
#
# Checks with no plant, each because no test can see it removed:
#   - the TLS 1.2 PRF's wipe of its HMAC state (mac() in schedule12.c):
#     security's gsec_hmac_final wipes the context on every path the PRF
#     reaches, so the PRF's own wipe matters only after an update that fails,
#     which no argument the PRF passes can cause; planted, it survives.
#   - the refusal of a TLS 1.2 CertificateRequest with no scheme to list
#     (build_one_request): such a list also gives no certificate type, which
#     the message builder refuses with the same code. What is planted is the
#     request being left out instead (slhdsa-cr12-skipped).
#   - the AEAD tag check on a ticket: the primitive wipes the plaintext of a
#     tag that fails, which shadows the check (design.md, tickets).
plants() {
  if [ -n "${CONTROLS_PLANTS_FILE:-}" ]; then
    # For testing this runner itself: these rows, in the same format, instead.
    cat "$CONTROLS_PLANTS_FILE"
    return
  fi
  cat <<'PLANTS'
finished	src/schedule/schedule.c	        : (same == GSEC_ERR_MISMATCH ? GTLS_ERR_FINISHED : gtls_from_gsec(same));	        : GTLS_OK;	testNegative
certificate-verify	src/client/client.c	if (verdict != GCERT_OK) {\n    return gtls_conn_fail(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);	if (verdict != GCERT_OK \&\& 0) {\n    return gtls_conn_fail(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);	testNegative
downgrade	src/client/client.c	if (len >= 34u \&\& gtls_msg_downgrade_sentinel(body + 2) != 0) {	if (0) {	testNegative
host	src/client/verify.c	return GTLS_ERR_CERT_HOST;	return GTLS_OK;	testNegative
purpose	src/client/verify.c	if (gcert_x509_purpose(\&leaf, purpose) != GCERT_OK) {	if (0) {	testNegative
key-schedule-label	src/schedule/schedule.c	"c hs traffic"	"s hs traffic"	testRfc8448
transcript-restart	src/client/client.c	result = gtls_transcript_restart(\&c->sec.transcript, hash);	result = GTLS_OK;	testRfc8448
message-size-cap	src/client/client.c	if (body > c->limits.max_handshake_message \|\|	if (0 \|\|	testNegative
wipe-on-failure	src/client/client.c	(void)gsec_wipe(\&c->sec, sizeof c->sec);\n  drop_mlkem_dk(c);\n}\n\nGTLS_Result gtls_conn_fail	(void)c;\n}\n\nGTLS_Result gtls_conn_fail	testNegative
epoch-rule	src/client/client.c	if (epoch != gtls_conn_expected_epoch(c->state)) {	if (0) {	testNegative
share-group	src/client/client.c	if (!share_sent(c, sh.group)) {	if (0) {	testNegative
scalar-range	src/client/client.c	return (int)(borrow & (((acc | (0u - acc)) >> 31) & 1u));	return (int)(1u \| (acc \& 0u));	testClient
chain-verdict	src/client/verify.c	case GCERT_ERR_MISMATCH:\n      switch (chain->failure) {	case GCERT_ERR_MISMATCH:\n      if (1) {\n        return GTLS_OK;\n      }\n      switch (chain->failure) {	testNegative
session-id-echo	src/client/client.c	sh.session_id_len != c->session_id_len \|\|	0 \|\|	testClient
record-nonce	src/record/record.c	nonce[GTLS_IV_LEN - 1u - i] ^= (unsigned char)(k->seq >> (8u * i));	(void)i;	testRecord
record-nonce-byte-order	src/record/record.c	(unsigned char)(k->seq >> (8u * i));	(unsigned char)(k->seq >> (8u * (7u - i)));	testRecord
traffic-update-label	src/record/record.c	"traffic upd"	"traffic upx"	testRecord
record-padding-strip	src/record/record.c	for (i = body; i > 0 \&\& pt[i - 1u] == 0; i--) {	for (i = body; i > 0 \&\& 0; i--) {	testRecord
record-padding-cap	src/record/record.c	if (pad > max_padding) {	if (pad > max_padding \&\& 0) {	testRecord
record-inner-cap	src/record/record.c	if (body > GTLS_RECORD_PLAIN_MAX + 1u) {	if (0) {	testRecord
record-seq-limit	src/record/record.c	if (k->seq >= k->limit) {\n    return GTLS_ERR_LIMIT;\n  }\n  if (out->err != GTLS_OK) {	if (0) {\n    return GTLS_ERR_LIMIT;\n  }\n  if (out->err != GTLS_OK) {	testRecord
record-type-zero	src/record/record.c	(void)gsec_wipe(pt, body);\n    return GTLS_ERR_PROTOCOL;	(void)gsec_wipe(pt, body);\n    return GTLS_ERR_MISMATCH;	testRecord
record-authentication	src/record/record.c	if (result != GTLS_OK) {\n    (void)gsec_wipe(pt, body);\n    return result;\n  }	if (0) {\n    (void)gsec_wipe(pt, body);\n    return result;\n  }	testRecord
record-overflow	src/client/stream.c	if (len > GTLS_RECORD_CIPHERTEXT_MAX \|\|	if (0 \|\|	testStream
stream-truncation	src/client/stream.c	return gtls_conn_fail(c, GTLS_ERR_TRUNCATED, GTLS_ALERT_NONE);	return GTLS_OK;	testStream
stream-ccs-limit	src/client/stream.c	\|\| ++c->ccs_seen > GTLS_CCS_MAX	\|\| 0	testStream
stream-ccs-before-retry	src/client/stream.c	if (c->role == GTLS_ROLE_CLIENT \&\& c->state == GTLS_STATE_WAIT_SH2 \&\&	if (0 \&\&	testStream
key-update-answer	src/client/stream.c	if (request == 1u \&\& !c->ku_answer_queued \&\& !c->local_closed) {	if (0) {	testStream
key-update-limit	src/client/stream.c	if (c->sec.wr.seq + 1u >= c->sec.wr.limit) {	if (0) {	testStream
bad-record-mac-alert	src/client/stream.c	return gtls_conn_fail(c, result, GTLS_ALERT_BAD_RECORD_MAC);	return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);	testStream
alpn13-ignored	src/server/server.c	int narrowed = o->version == 0x0303u \&\& x->alpn12_differs;	int narrowed = 0;	testServer12	Server12Flight.ATls13OnlyProtocolIsNotSelected
alpn13-applied-to-13	src/server/server.c	int narrowed = o->version == 0x0303u \&\& x->alpn12_differs;	int narrowed = x->alpn12_differs;	testServer	ServerAlpn.ATls13OnlyProtocolIsSelectedUnderTls13
alpn13-unknown-name-accepted	src/client/context.c	if (only == NULL \|\| j == config->alpn_count) {	if (only == NULL) {	testServer	ServerAlpn.ATls13OnlyNameMustBeInTheList
server-alpn-overlap	src/server/server.c	    if (c->alpn_selected_len == 0) {\n      return 0;\n    }	    if (0) {\n      return 0;\n    }	testServer
local-certificate-default-identity	src/server/server.c	*der = c->context->identities[index].chain;\n  *len = c->context->identities[index].chain_len[0];	*der = c->context->identities[c->context->default_identity].chain;\n  *len = c->context->identities[c->context->default_identity].chain_len[0];	testServer	ServerSni.TheLocalCertificateIsTheChosenIdentitysLeaf
local-certificate-before-choice	src/server/server.c	  result = gtls_conn_identity(c, \&index);	  result = gtls_conn_identity(c, \&index);\n  if (result == GTLS_ERR_INVALID \&\& c != NULL \&\& c->role == GTLS_ROLE_SERVER) {\n    index = c->identity_index;\n    result = GTLS_OK;\n  }	testServer	ServerSni.TheLocalCertificateIsTheChosenIdentitysLeaf
server-sni-match	src/server/server.c	return plen == hlen \&\& names_equal(pat, host, plen);	return 1;	testServer
server-client-finished	src/server/server.c	result = gtls_finished_check(hash, c->sec.schedule.c_hs, c->scratch.th, got, hlen,\n        \&c->scratch.mac);	result = GTLS_OK;	testServer
server-second-retry	src/server/server.c	/* The retry would need another retry, which RFC 8446 does not allow. */\n      return gtls_conn_unexpected(c);	/* The retry would need another retry, which RFC 8446 does not allow. */\n      return gtls_conn_illegal(c);	testServer
server-version	src/server/server.c	} else if (tls12 \&\& (enabled \& GTLS_VERSION_TLS12) != 0) {	} else if (1) {	testServer
server-scheme-fits	src/server/server.c	gcert_key_scheme_fits((GCERT_SigScheme)s, id->key_kind)	(id->key_kind \|\| 1)	testServer
server-cv-label	src/client/verify.c	static const char server_label[] = "TLS 1.3, server CertificateVerify";	static const char server_label[] = "TLS 1.3, client CertificateVerify";	testRfc8448
plain-alert-connected	src/client/stream.c	!(type == GTLS_CT_ALERT \&\& c->state != GTLS_STATE_CONNECTED \&\& len == 2u)	!(type == GTLS_CT_ALERT \&\& len == 2u)	testEdges
plain-alert-length	src/client/stream.c	c->state != GTLS_STATE_CONNECTED \&\& len == 2u	c->state != GTLS_STATE_CONNECTED	testEdges
plain-alert-clean-close	src/client/stream.c	if (!authenticated) {	if (!authenticated \&\& 0) {	testEdges
fragment-interleave	src/client/stream.c	if (c->in.len != 0 \&\& (type == GTLS_CT_CHANGE_CIPHER_SPEC \|\| type == GTLS_CT_ALERT)) {	if (0) {	testEdges
fragment-alert-inner	src/client/stream.c	      if (c->in.len != 0) {\n        result = gtls_conn_unexpected(c);	      if (0) {\n        result = gtls_conn_unexpected(c);	testEdges
fragment-app-data	src/client/stream.c	(c->in.len != 0 \&\& c->version != 0x0303u)) {	(c->in.len != 0 \&\& 0)) {	testEdges
key-update-last	src/client/client.c	        (was_key_update \&\& c->mode == GTLS_MODE_STREAM))) {	(was_key_update \&\& 0))) {	testEdges
key-update-after-close	src/client/stream.c	!c->ku_answer_queued \&\& !c->local_closed) {	!c->ku_answer_queued) {	testEdges
key-update-run-reset	src/client/stream.c	c->ku_run = 0; /* data between updates: they are not a flood */	(void)0;	testEdges
key-update-queued-count	src/client/stream.c	      if (c->ku_queued > 0) {\n        c->ku_queued--;\n      }	      if (c->ku_queued > 0) {\n      }	testEdges
key-update-answer-once	src/client/stream.c	if (request == 1u \&\& !c->ku_answer_queued \&\& !c->local_closed) {	if (request == 1u \&\& !c->local_closed) {	testEdges
key-update-own-request-not-answer	src/client/stream.c	  if (request == 0u) {\n    c->ku_answer_queued = 1;	  if (1) {\n    c->ku_answer_queued = 1;	testStream	KeyUpdate.AnUpdateThisEndAskedForItselfIsNotTheAnswerToARequest
key-update-answer-sent	src/client/stream.c	      if (c->ku_queued == 0) {\n        c->ku_answer_queued = 0;\n      }	      if (0) {\n        c->ku_answer_queued = 0;\n      }	testStream	KeyUpdate.RequestsReadBeforeTheAnswerGoesOutGetOneAnswerAndEachReadAloneGetsItsOwn
server-alert-key	src/client/stream.c	(c->state == GTLS_STATE_CONNECTED \|\| c->state == GTLS_STATE_S_WAIT_FIN \|\|\n          c->state == GTLS_STATE_S_WAIT_EOED \|\| c->state == GTLS_STATE_S_WAIT_CERT \|\|\n          c->state == GTLS_STATE_S_WAIT_CV)) {	(c->state == GTLS_STATE_CONNECTED \|\| c->state == GTLS_STATE_S_WAIT_FIN \|\|\n          c->state == GTLS_STATE_S_WAIT_CERT \|\|\n          c->state == GTLS_STATE_S_WAIT_CV)) {	testEarly	EarlyClose.*
client-dummy-record	src/client/stream.c	if (c->role == GTLS_ROLE_CLIENT \&\& c->context->middlebox_compat) {	if (0) {	testEdges
alpn-bytes	src/server/server.c	o->alpn[k].len == n \&\& gsec_equal(o->alpn[k].p, list + off + 1u, n) == GSEC_OK	o->alpn[k].len == n	testEdges
alpn-length	src/server/server.c	o->alpn[k].len == n \&\& gsec_equal(	gsec_equal(	testEdges
retry-suites	src/server/server.c	gsec_equal(first.suites, o->ch.suites, first.suites_len) != GSEC_OK \|\|	0 \|\|	testEdges
retry-extension-bytes	src/server/server.c	a->len != b->len \|\| gsec_equal(a->data, b->data, a->len) != GSEC_OK	a->len != b->len	testEdges
retry-extension-length	src/server/server.c	a->len != b->len \|\| gsec_equal(a->data, b->data, a->len) != GSEC_OK	gsec_equal(a->data, b->data, a->len < b->len ? a->len : b->len) != GSEC_OK	testEdges
retry-extension-order	src/server/server.c	b = \&o->ch.exts[j++];	b = gtls_msg_find_ext(o->ch.exts, o->ch.ext_count, a->type); j++;	testEdges	RetryConsistency.TheOrderOfTheExtensionsIsPartOfTheHello
context-chain-count	src/client/context.c	in->chain_count > GTLS_CERT_MAX \|\|	0 \|\|	testEdges
context-chain-empty	src/client/context.c	in->chain[i] == NULL \|\| in->chain_lens[i] == 0 \|\|	in->chain[i] == NULL \|\|	testEdges
context-chain-total	src/client/context.c	in->chain_lens[i] > 0xffffffu - total) {	0) {	testEdges
context-chain-fit	src/client/context.c	if (msg + gtls_flight_reserve(gcert_key_kind(in->key)) > x->limits.max_output_bytes) {	if (msg + gtls_flight_reserve(gcert_key_kind(in->key)) > x->limits.max_output_bytes \&\& 0) {	testEdges
context-hello-cap	src/client/context.c	config->limits->max_client_hello > GTLS_HELLO_MAX - 4u) {	0) {	testEdges
sni-exact-first	src/server/server.c	    if (plen == hlen \&\& names_equal(pat, host, plen)) {\n      return 2;	    if (0) {\n      return 2;	testEdges
sni-fallback	src/server/server.c	          if (s != 0) {\n            c->identity_index = i;	          if (1) {\n            c->identity_index = i;	testEdges
sni-first-match	src/server/server.c	            found = 1;\n            break;	            found = 1;	testEdges
sni-length	src/server/server.c	if (o->host.len > 255u) {	if (0) {	testEdges
sni-strict-refuses	src/server/server.c	  return gtls_conn_fail(c, GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);	  return GTLS_OK;	testSni	StrictServerName.RefusesANameNoIdentityServesWithAFatalUnrecognizedName
sni-strict-refuses-ticket	src/server/server.c	  return gtls_conn_fail(c, GTLS_ERR_SERVER_NAME, GTLS_ALERT_UNRECOGNIZED_NAME);	  return GTLS_OK;	testSni	StrictServerName.AValidTicketDoesNotGetAnUnrecognizedNamePast
sni-strict-no-default	src/server/server.c	    if (!found \&\& x->strict_server_name \&\& o->host.len != 0) {	    if (!found \&\& x->strict_server_name \&\& o->host.len != 0 \&\& r->active) {	testSni	StrictServerName.NeverAnswersARecognizedNameWithTheDefaultIdentity
sni-strict-no-default12	src/server/server.c	  if (!found \&\& !(x->strict_server_name \&\& o->host.len != 0) \&\&	  if (!found \&\&	testSni	StrictServerName.NeverAnswersARecognizedNameWithTheDefaultIdentity
sni-strict-resume-by-name	src/server/server.c	    if (!found \&\& x->strict_server_name \&\& o->host.len != 0) {	    if (!found \&\& x->strict_server_name \&\& o->host.len != 0 \&\& !r->active) {	testSni	StrictServerName.AResumptionIsCreditedToAnIdentityTheNameMatches
sni-absent-served	src/server/server.c	    if (x->require_server_name) {	    if (1) {	testSni	RequireServerName.IsOffByDefaultAndAHelloWithoutANameGetsTheDefaultIdentity
sni-absent-required	src/server/server.c	    if (x->require_server_name) {	    if (0) {	testSni	RequireServerName.RefusesAHelloWithoutANameWithTheVersionsAlert
sni-absent-alert12	src/server/server.c	          ? GTLS_ALERT_HANDSHAKE_FAILURE : GTLS_ALERT_MISSING_EXTENSION);	          ? GTLS_ALERT_MISSING_EXTENSION : GTLS_ALERT_MISSING_EXTENSION);	testSni	RequireServerName.RefusesAHelloWithoutANameWithTheVersionsAlert
sni-settings-client-strict	src/client/context.c	        config->strict_server_name != 0 \|\| config->require_server_name != 0) {	        config->require_server_name != 0) {	testSni	ServerNameSettings.AClientContextRefusesEither
sni-settings-client-require	src/client/context.c	        config->strict_server_name != 0 \|\| config->require_server_name != 0) {	        config->strict_server_name != 0) {	testSni	ServerNameSettings.AClientContextRefusesEither
sni-trailing-dot	src/server/server.c	  if (o->host.len != 0 \&\& o->host.p[o->host.len - 1u] == '.') {	  if (0) {	testSni	ServerNameForm.OneTrailingDotIsDroppedBeforeTheNameIsUsed
sni-ip-literal	src/server/server.c	  if (o->host.len != 0 \&\& gtls_name_is_ip_literal(o->host.p, o->host.len)) {	  if (0) {	testSni	ServerNameForm.AnIpLiteralIsTakenAsNoName
sni-ip-literal-brackets	src/client/context.c	  if (len >= 2u \&\& name[0] == '[' \&\& name[len - 1u] == ']') {	  if (0) {	testSni	ServerNameForm.AnIpLiteralIsTakenAsNoName
sni-unusable-required	src/server/server.c	    if (x->require_server_name \&\& o->sni_unusable) {	    if (0) {	testSni	ServerNameForm.AnExtensionThatNamesNoHostIsUnusable
sni-unusable-marked	src/server/server.c	  o->sni_unusable = o->host.len == 0;	  o->sni_unusable = 0;	testSni	ServerNameForm.AnExtensionThatNamesNoHostIsUnusable
sni-identity-name-dot	src/client/context.c	    if (in->names[i][n - 1u] == '.' \|\|	    if (0 \|\|	testSni	ServerNameForm.AnIdentityNameThatEndsInADotOrIsAnAddressIsRefused
sni-identity-name-ip	src/client/context.c	        gtls_name_is_ip_literal((const unsigned char *)in->names[i], n)) {	        0) {	testSni	ServerNameForm.AnIdentityNameThatEndsInADotOrIsAnAddressIsRefused
sni-refused-readable	src/server/server.c	  if (c->state == GTLS_STATE_FAILED \&\& c->failure != GTLS_ERR_SERVER_NAME) {	  if (c->state == GTLS_STATE_FAILED) {	testSni	ServerNameForm.ARefusedNameStaysReadable
sni-copied-first	src/server/server.c	  result = copy_sni(c, \&o.host);\n  if (result == GTLS_OK) {\n    result = check_server_name(c, \&o);\n  }	  result = check_server_name(c, \&o);\n  if (result == GTLS_OK) {\n    result = copy_sni(c, \&o.host);\n  }	testSni	ServerNameForm.ARefusedNameStaysReadable
sni-copied-first12	src/server/server.c	  result = copy_sni(c, \&o->host);\n  if (result == GTLS_OK) {\n    result = check_server_name(c, o);\n  }	  result = check_server_name(c, o);\n  if (result == GTLS_OK) {\n    result = copy_sni(c, \&o->host);\n  }	testSni	ServerNameForm.ARefusedNameStaysReadable
sni-both-nameless	src/client/context.c	    if (config->strict_server_name != 0 \&\& config->require_server_name != 0) {	    if (0) {	testSni	ServerNameSettings.BothTogetherWithNoNamedIdentityAreRefused
sni-retry-first	src/server/server.c	  if (second) {\n    result = check_retry(c, \&o, now);	  if (second) {\n    result = check_server_name(c, \&o);\n    if (result == GTLS_OK) {\n      result = check_retry(c, \&o, now);\n    }	testSni	ServerNameRetry.ASecondHelloThatChangesOrDropsTheNameIsIllegalUnderEverySetting
sni-before-ticket	src/server/server.c	  result = copy_sni(c, \&o.host);\n  if (result == GTLS_OK) {	  result = copy_sni(c, \&o.host);\n  if (result == GTLS_OK \&\& try_resume(c, \&o, now, r) == GTLS_OK) {	testSni	StrictServerName.AnUnrecognizedNameIsRefusedBeforeAnyTicketIsOpened
sni-before-ticket12	src/server/server.c	  result = copy_sni(c, \&o->host);\n  if (result == GTLS_OK) {	  result = copy_sni(c, \&o->host);\n  if (result == GTLS_OK \&\& try_resume12(c, o, now) >= 0) {	testSni	StrictServerName.AnUnrecognizedNameIsRefusedBeforeAnyTicketIsOpened
seal-padding-wrap	src/record/record.c	padding > GTLS_RECORD_PLAIN_MAX - pt_len	pt_len + 1u + padding > GTLS_RECORD_PLAIN_MAX + 1u	testEdges
signer-length	src/server/server.c	if (result == GTLS_OK \&\& (*sig_len == 0 \|\| *sig_len > cap)) {	if (0) {	testEdges
handshake-key-limit	src/client/stream.c	epoch == GTLS_EPOCH_APPLICATION ? c->limits.max_records_per_key : 0	c->limits.max_records_per_key	testEdges
wire-room	src/client/client.c	2u * (size_t)c->limits.max_output_bytes + 4096u + GTLS_RECORD_HEADER +\n          GTLS_RECORD_CIPHER_MAX);	2u * (size_t)c->limits.max_output_bytes + 4096u);	testEdges
oom-in-flight	src/server/server.c	  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  result = gtls_transcript_snapshot(\&c->sec.transcript, hash, k->th);\n  if (result == GTLS_OK) {\n    result = resumed	  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  result = gtls_transcript_snapshot(\&c->sec.transcript, hash, k->th);\n  if (result == GTLS_OK) {\n    result = resumed	testAlloc
oom-in-record-buffer	src/client/stream.c	      *consumed = pos;\n      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);	      *consumed = pos;\n      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);	testAlloc
alloc12-session-oom-silent	src/client/client.c	      gtls_session_free(s);\n      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);\n    }\n    if (c->session_count != 0) {	      gtls_session_free(s);\n      return GTLS_OK;\n    }\n    if (c->session_count != 0) {	testAlloc12	Flows/Alloc12Sweep.FailingEachAllocationOfAFull*
alloc12-session-oom-leak	src/client/client.c	      gtls_session_free(s);\n      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);\n    }\n    if (c->session_count != 0) {	      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);\n    }\n    if (c->session_count != 0) {	testAlloc12	Flows/Alloc12Sweep.FailingEachAllocationOfAFull*
alloc12-ticket-oom-internal	src/server/server.c	  (void)gsec_wipe(c->scratch.iv, sizeof c->scratch.iv);\n  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);	  (void)gsec_wipe(c->scratch.iv, sizeof c->scratch.iv);\n  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);	testAlloc12	Flows/Alloc12Sweep.FailingEachAllocationOfAFull*
stream-output-flush-swallowed	src/client/stream.c	    result = gtls_stream_flush(c);\n  }\n  *data = c->wire.data;	    (void)gtls_stream_flush(c);\n  }\n  *data = c->wire.data;	testAlloc	Flows/StreamCallSweep.*
alloc12-offer-oom-silent	src/session/session.c	  if (c->offer == NULL) {\n    return GTLS_ERR_OOM;\n  }\n  c->offer_time = unix_time;	  if (c->offer == NULL) {\n    return GTLS_OK;\n  }\n  c->offer_time = unix_time;	testAlloc12	Flows/Alloc12Sweep.FailingEachAllocationOfAResumption*
psk-last	src/server/server.c	if (e != NULL && ch->exts[ch->ext_count - 1u].type != GTLS_EXT_PRE_SHARED_KEY) {	if (0) {	testPsk
psk-modes-present	src/server/server.c	if (e != NULL && modes == NULL) {\n      return missing(c);	if (e != NULL && modes == NULL) {\n      return gtls_conn_illegal(c);	testPsk
tickets-wanted	src/server/server.c	if (x->ticket_count == 0 || !c->tickets_wanted ||	if (x->ticket_count == 0 ||	testResume
psk-offer-parsed	src/server/server.c	result = gtls_msg_parse_ch_psk_offer(e, \&c->limits, \&o->psk_offer);	result = GTLS_OK; (void)o->psk_offer;	testPsk
psk-count-equal	src/msg/msg.c	if (n_ids != n_binders) {	if (0) {	testPsk
psk-count-cap	src/msg/msg.c	++n_ids > limits->max_tickets	(++n_ids > limits->max_tickets \&\& 0)	testTicket
psk-binder-length	src/msg/msg.c	result = gtls_reader_vector(\&binders, 1, 32, 0, \&binder);	result = gtls_reader_vector(\&binders, 1, 0, 0, \&binder);	testPsk
early-data-empty	src/msg/msg.c	return e->len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT;	(void)e->len; return GTLS_OK;	testPsk
early-data-seen	src/server/server.c	c->early_skip = 1;	(void)0;	testPsk
early-skip-needs-offer	src/client/stream.c	result == GTLS_ERR_MISMATCH \&\& c->early_skip \&\&	result == GTLS_ERR_MISMATCH \&\&	testPsk
early-skip-ends-on-open	src/client/stream.c	c->early_skip = 0; /* a record that opens ends the early data */	(void)0;	testPsk
early-skip-cap	src/client/stream.c	if (cost > budget - c->early_skipped) {	if (0) {	testPsk
early-skip-after-retry	src/client/stream.c	if (c->early_skip \&\& epoch == GTLS_EPOCH_INITIAL \&\& type == GTLS_CT_APPLICATION_DATA) {	if (0) {	testPsk
early-skip-header	src/client/stream.c	!(c->early_skip \&\& type == GTLS_CT_APPLICATION_DATA)	1	testPsk
retry-early-data	src/server/server.c	while (j < o->ch.ext_count \&\& o->ch.exts[j].type == GTLS_EXT_PADDING) {	while (j < o->ch.ext_count \&\& (o->ch.exts[j].type == GTLS_EXT_PADDING \|\| o->ch.exts[j].type == GTLS_EXT_EARLY_DATA)) {	testPsk
retry-ends-skip	src/server/server.c	    c->early_skip = 0;\n  } else {	    (void)0;\n  } else {	testPsk
retry-may-drop-early-data	src/server/server.c	first.exts[i].type == GTLS_EXT_EARLY_DATA \|\|	0 \|\|	testPsk
retry-may-drop-psk	src/server/server.c	(first.exts[i].type == GTLS_EXT_PRE_SHARED_KEY \&\& !psk_kept)	(first.exts[i].type == GTLS_EXT_PRE_SHARED_KEY \&\& !psk_kept \&\& 0)	testPsk
retry-may-refresh-psk	src/server/server.c	a->type == GTLS_EXT_PRE_SHARED_KEY) {	0) {	testPsk
retry-psk-keep-usable	src/server/server.c	drop = gtls_suite_hash(t->suite) !=\n        gtls_suite_hash((uint32_t)c->suite);	drop = t->suite != 0 \|\| 1;	testPsk	PskRetry.*
retry-psk-none-added	src/server/server.c	return more ? gtls_conn_illegal(c) : GTLS_OK;	return more \&\& 0 ? gtls_conn_illegal(c) : GTLS_OK;	testPsk	PskRetry.*
retry-psk-same-identity	src/server/server.c	if (more \&\& a_len == b_len \&\& gsec_equal(a, b, a_len) == GSEC_OK) {	if (more) {	testPsk	PskRetry.*
psk-count-cap-edge	src/msg/msg.c	++n_ids > limits->max_tickets	++n_ids >= limits->max_tickets	testPsk
psk-binder-cap	src/msg/msg.c	++n_binders > limits->max_tickets	(++n_binders > limits->max_tickets \&\& 0)	testPsk
psk-binder-cap-edge	src/msg/msg.c	++n_binders > limits->max_tickets	++n_binders >= limits->max_tickets	testPsk
psk-empty-identity	src/msg/msg.c	gtls_reader_vector(\&ids, 2, 1, 0, \&identity)	gtls_reader_vector(\&ids, 2, 0, 0, \&identity)	testPsk
psk-ids-min-high	src/msg/msg.c	gtls_reader_vector(\&r, 2, 7, 0, \&ids)	gtls_reader_vector(\&r, 2, 8, 0, \&ids)	testPsk
psk-ids-min-zero	src/msg/msg.c	gtls_reader_vector(\&r, 2, 7, 0, \&ids)	gtls_reader_vector(\&r, 2, 0, 0, \&ids)	testPsk
psk-binder-31	src/msg/msg.c	gtls_reader_vector(\&binders, 1, 32, 0, \&binder)	gtls_reader_vector(\&binders, 1, 31, 0, \&binder)	testPsk
psk-modes-parse-result	src/server/server.c	result = gtls_msg_parse_ch_psk_modes(modes, \&o->psk_dhe);\n      if (result != GTLS_OK) {	result = gtls_msg_parse_ch_psk_modes(modes, \&o->psk_dhe);\n      if (0) {	testPsk
early-data-parse-result	src/server/server.c	result = gtls_msg_parse_ch_early_data(e);\n    if (result != GTLS_OK) {	result = gtls_msg_parse_ch_early_data(e);\n    if (0) {	testPsk
early-data-needs-psk	src/server/server.c	    if (o.early_data \&\& o.psk) {	    if (o.early_data) {	testPsk
early-limit-resolve	src/core/core.c	  GTLS_RESOLVE_ZERO(max_early_skip_bytes)\n	  (void)0;\n	testPsk
early-skip-only-mismatch	src/client/stream.c	if (result == GTLS_ERR_MISMATCH \&\& c->early_skip	if (result != GTLS_OK \&\& c->early_skip	testPsk
early-skip-header-type	src/client/stream.c	!(c->early_skip \&\& type == GTLS_CT_APPLICATION_DATA)	!c->early_skip	testPsk
early-skip-seq-advance	src/client/stream.c	      return skip_early(c, blen);\n    }\n    if (result == GTLS_ERR_MISMATCH \&\& c->state == GTLS_STATE_S_WAIT_EOED \&\&	      c->sec.rd.seq++;\n      return skip_early(c, blen);\n    }\n    if (result == GTLS_ERR_MISMATCH \&\& c->state == GTLS_STATE_S_WAIT_EOED \&\&	testPsk
early-skip-pending-fragment	src/client/stream.c	and early data is not that. */\n    return gtls_conn_unexpected(c);	and early data is not that. */\n    (void)0;	testPsk
binder-check	src/server/server.c	    result = gtls_binder_check(hash,	    result = GTLS_OK; (void)gtls_binder_check(hash,	testResume
binder-compare	src/schedule/schedule.c	        : (same == GSEC_ERR_MISMATCH ? GTLS_ERR_MISMATCH : gtls_from_gsec(same));	        : GTLS_OK;	testTicket
binder-length	src/schedule/schedule.c	if (got_len != hlen) {\n    return GTLS_ERR_MISMATCH;	if (0 \&\& got_len != hlen) {\n    return GTLS_ERR_MISMATCH;	testResume
binder-transcript	src/server/server.c	o->psk_trunc, c->scratch.th);	o->psk_trunc - 1u, c->scratch.th);	testResume
ticket-key-name	src/session/ticket.c	gsec_equal(keys[i].name, ticket, GTLS_TICKET_KEY_NAME_LEN) == GSEC_OK) {	1) {	testTicket
ticket-key-expiry	src/session/ticket.c	if (now < keys[i].not_after \&\&	if ((now < keys[i].not_after \|\| 1) \&\&	testTicket
ticket-sealing-newest	src/session/ticket.c	(best == NULL \|\| keys[i].not_before > best->not_before)	(best == NULL)	testTicket
ticket-sealing-window	src/session/ticket.c	if (keys[i].not_before <= now \&\& now < keys[i].not_after \&\&	if (now < keys[i].not_after \&\&	testTicket
ticket-state-version	src/session/ticket.c	    if (want != 0x0304u \|\|\n        (version != GTLS_TICKET_STATE_VERSION \&\& version != GTLS_TICKET_STATE_VERSION_EARLY \&\&\n         version != GTLS_TICKET_STATE_VERSION_ID13 \&\& version != GTLS_TICKET_STATE_VERSION_REV13)) {	    if (want != 0x0304u) {	testTicket
ticket-state-lifetime	src/session/ticket.c	  if (t->lifetime > GTLS_TICKET_LIFETIME_MAX) {	  if (0) {	testTicket
ticket-state-exact	src/session/ticket.c	if (n - at != t->sni_len) {	if (n - at < t->sni_len) {	testTicket
ticket-fresh-lifetime	src/session/ticket.c	if (elapsed_s >= p->lifetime) {	if (0) {	testTicket
ticket-fresh-window	src/session/ticket.c	return diff <= (int64_t)window_ms;	return diff <= (int64_t)window_ms \|\| 1;	testTicket
ticket-fresh-age-add	src/session/ticket.c	client_ms = (int64_t)(uint32_t)(obfuscated_age - p->age_add);	client_ms = (int64_t)obfuscated_age;	testTicket
ticket-fresh-future	src/session/ticket.c	if (elapsed_s > GTLS_TICKET_AGE_WINDOW_MAX) {	if (0) {	testTicket
ticket-fresh-lifetime-max	src/session/ticket.c	if (p->lifetime > GTLS_TICKET_LIFETIME_MAX) {\n    return 0;	if (0) {\n    return 0;	testTicket
resume-sni	src/server/server.c	static int ticket_names_match(const GTLS_TicketPlain * t, const Offer * o) {\n  return t->sni_len == o->host.len \&\& names_equal(t->sni, o->host.p, t->sni_len);	static int ticket_names_match(const GTLS_TicketPlain * t, const Offer * o) {\n  (void)t;\n  (void)o;\n  return 1;	testResume
resume-alpn	src/server/server.c	(t->alpn_len == 0 \|\| offered_alpn(o, t->alpn, t->alpn_len)) \&\&	1 \&\&	testResume
resume-suite-context	src/server/server.c	offered_suite(o, t->suite) \&\& context_suite(x, t->suite) \&\&	offered_suite(o, t->suite) \&\& 1 \&\&	testResume
resume-suite-offered	src/server/server.c	good = offered_suite(o, t->suite) \&\& context_suite(x, t->suite) \&\&	good = 1 \&\& context_suite(x, t->suite) \&\&	testResume
resume-fresh	src/server/server.c	gtls_ticket_fresh(t, now, en->age, x->ticket_age_window * 1000u) \&\&	1 \&\&	testResume
resume-dhe	src/server/server.c	if (!o->psk \|\| !o->psk_dhe \|\| x->ticket_key_count == 0 \|\| x->ticket_count == 0) {	if (!o->psk \|\| x->ticket_key_count == 0 \|\| x->ticket_count == 0) {	testResume
resume-retry-suite	src/server/server.c	if (second \&\& r->active \&\& r->plain.suite != (uint32_t)c->suite) {	if (0) {	testResume
resume-suite-choice	src/server/server.c	} else if (r->active) {\n    c->suite = (GTLS_Suite)r->plain.suite;	} else if (0) {\n    c->suite = (GTLS_Suite)r->plain.suite;	testResume
resume-needs-no-scheme	src/server/server.c	if (c->scheme == 0 \&\& !r->active) {	if (c->scheme == 0) {	testResume
resume-no-certificate	src/server/server.c	if (!resumed) {\n    result = send_authentication	if (1) {\n    result = send_authentication	testResume
resume-selects-psk	src/server/server.c	sp.psk = resumed;	sp.psk = 0;	testResume
resume-early-secret	src/server/server.c	result = resumed ? gtls_schedule_early_psk(	result = 0 ? gtls_schedule_early_psk(	testResume
ticket-resumption-secret-server	src/server/server.c	result = gtls_schedule_keep_resumption(\&c->sec.schedule, c->scratch.th);	result = gtls_schedule_keep_resumption(\&c->sec.schedule, c->sec.schedule.c_hs);	testResume
ticket-nonce	src/server/server.c	      nonce[0] = (unsigned char)c->tickets_issued;	      nonce[0] = 0;	testResume
ticket-count	src/server/server.c	for (i = 0; i < x->ticket_count; i++) {	for (i = 0; i < x->ticket_count + 1u; i++) {	testResume
ticket-lifetime-sent	src/server/server.c	t.lifetime = p->lifetime;	t.lifetime = 0;	testResume
ticket-age-add-sent	src/server/server.c	t.age_add = p->age_add;	t.age_add = 0;	testResume
client-binder	src/client/client.c	result = patch_binder(c, \&empty, \&c->hello);	result = GTLS_OK;	testResume
client-binder-retry	src/client/client.c	result = patch_binder(c, \&c->sec.transcript, \&h2);	result = GTLS_OK;	testResume
client-retry-hash	src/client/client.c	if (offer13(c) != NULL \&\& hash == gtls_suite_hash(c->offer->suite)) {	if (offer13(c) != NULL) {	testResume
client-age	src/client/client.c	return (uint32_t)(elapsed * 1000u) + s->age_add;	return (uint32_t)(elapsed * 1000u);	testResume
client-psk-index	src/client/client.c	sh.psk_identity != 0 \|\|	0 \|\|	testResume
client-psk-hash	src/client/client.c	gtls_suite_hash(sh.suite) != offered_hash(c)	0	testResume
client-skips-certificate	src/client/client.c	c->state = c->resumed ? GTLS_STATE_WAIT_FIN : GTLS_STATE_WAIT_CERT;	c->state = GTLS_STATE_WAIT_CERT;	testResume
client-lifetime-zero	src/client/client.c	if (t.lifetime == 0) {	if (0) {	testResume
client-lifetime-cap	src/client/client.c	s->lifetime = t->lifetime < GTLS_TICKET_LIFETIME_MAX ? t->lifetime : GTLS_TICKET_LIFETIME_MAX;	s->lifetime = t->lifetime;	testResume
ticket-resumption-secret-client	src/client/client.c	result = gtls_schedule_keep_resumption(\&c->sec.schedule, c->scratch.th);	result = gtls_schedule_keep_resumption(\&c->sec.schedule, c->sec.schedule.c_hs);	testResume
session-host-length	src/session/session.c	session->host_len != c->host_len \|\|	0 \|\|	testResume
session-host-name	src/session/session.c	!names_match(session->host, c->host, c->host_len)) {	0) {	testResume
session-suite-offered	src/session/session.c	if (!offered) {	if (!offered \&\& 0) {	testResume
session-expiry	src/session/session.c	(uint64_t)unix_time - (uint64_t)session->received >= session->lifetime) {	(uint64_t)unix_time - (uint64_t)session->received > session->lifetime) {	testResume
session-digest	src/session/session.c	if (gsec_equal(digest, p + len - GSEC_SHA256_DIGEST_LEN, GSEC_SHA256_DIGEST_LEN) != GSEC_OK) {	if (0) {	testTicket
session-version	src/session/session.c	if (len >= 1u \&\& p[0] != SESSION_VERSION) {	if (0) {	testTicket
session-ticket-limit	src/session/session.c	if (ticket_len > l.max_ticket_bytes) {	if (0) {	testTicket
session-psk-size	src/session/session.c	hash != GTLS_HASH_NONE \&\& secret_len == gtls_hash_len(hash) \&\&	hash != GTLS_HASH_NONE \&\&	testTicket
session-lifetime	src/session/session.c	r32(p + AT_LIFETIME) > GTLS_TICKET_LIFETIME_MAX	0	testTicket
session-length-exact	src/session/session.c	  if (len - at != ticket_len + IDENTITY_LEN + REV_FIXED + id_count * GTLS_REV_ID_LEN +	  if (len - at < ticket_len + IDENTITY_LEN + REV_FIXED + id_count * GTLS_REV_ID_LEN +	testTicket
session-blob-bound	src/session/session.c	          IDENTITY_LEN + REV_FIXED + GTLS_REV_IDS_MAX * GTLS_REV_ID_LEN +\n          GSEC_SHA256_DIGEST_LEN) {\n    return GTLS_ERR_LIMIT;	          IDENTITY_LEN + REV_FIXED + GTLS_REV_IDS_MAX * GTLS_REV_ID_LEN +\n          GSEC_SHA256_DIGEST_LEN + 1000000u) {\n    return GTLS_ERR_LIMIT;	testTicket
context-ticket-window	src/client/context.c	config->ticket_keys[i].not_after <= config->ticket_keys[i].not_before	0	testTicket
context-ticket-duplicate	src/client/context.c	GTLS_TICKET_KEY_NAME_LEN) == GSEC_OK) {	GTLS_TICKET_KEY_NAME_LEN) != GSEC_OK) {	testTicket
context-ticket-lifetime	src/client/context.c	config->ticket_lifetime > GTLS_TICKET_LIFETIME_MAX \|\|	0 \|\|	testTicket
context-ticket-window-max	src/client/context.c	config->ticket_age_window > GTLS_TICKET_AGE_WINDOW_MAX) {	0) {	testTicket
context-ticket-count	src/client/context.c	if (config->ticket_count > c->limits.max_tickets) {	if (0) {	testTicket
context-ticket-fit	src/client/context.c	if (config->ticket_key_count != 0 \&\& c->limits.max_ticket_bytes < GTLS_TICKET_MAX) {	if (0) {	testTicket
context-ticket-keys-max	src/client/context.c	config->ticket_key_count > GTLS_TICKET_KEYS_MAX \|\|	0 \|\|	testTicket
context-ticket-client	src/client/context.c	if (config->role == GTLS_ROLE_CLIENT \&\&\n      (config->ticket_keys != NULL	if (0 \&\&\n      (config->ticket_keys != NULL	testTicket
stream-ticket-flush	src/client/stream.c	if (type == GTLS_HS_KEY_UPDATE) {\n      if (c->ku_queued > 0) {	if (type == GTLS_HS_KEY_UPDATE \|\| 1) {\n      if (c->ku_queued > 0) {	testResume
resumption-label	src/schedule/schedule.c	return gtls_hkdf_expand_label(hash, res_master, hlen, "resumption", nonce,	return gtls_hkdf_expand_label(hash, res_master, hlen, "resumptiox", nonce,	testTicket
binder-label	src/schedule/schedule.c	result = gtls_derive_secret(s->hash, s->early, s->hlen, "res binder", empty,	result = gtls_derive_secret(s->hash, s->early, s->hlen, "res binderx", empty,	testTicket
res-master-label	src/schedule/schedule.c	return gtls_derive_secret(s->hash, s->master, s->hlen, "res master",	return gtls_derive_secret(s->hash, s->master, s->hlen, "res masterx",	testTicket
psk-identity-oversize-fallback	src/msg/msg.c	if (++n_ids > limits->max_tickets) {	if (identity.len > limits->max_ticket_bytes \|\| ++n_ids > limits->max_tickets) {	testPsk
ticket-count-max	src/client/context.c	if (config->ticket_count > GTLS_TICKET_COUNT_MAX) {	if (0) {	testTicket
ticket-nonce-byte	src/server/server.c	      nonce[0] = (unsigned char)c->tickets_issued;	      nonce[0] = (unsigned char)(c->tickets_issued \& 0x7f);	testResume
session-expires-saturate	src/session/session.c	info->expires = s->received > INT64_MAX - (int64_t)s->lifetime\n      ? INT64_MAX : s->received + (int64_t)s->lifetime;	info->expires = s->received + (int64_t)s->lifetime;	testTicket
session-parse-overflow	src/session/session.c	r32(p + AT_LIFETIME) > GTLS_TICKET_LIFETIME_MAX \|\|\n      (int64_t)r > INT64_MAX - (int64_t)r32(p + AT_LIFETIME)) {	r32(p + AT_LIFETIME) > GTLS_TICKET_LIFETIME_MAX \|\|\n      0) {	testTicket
client-ticket-oversize-discard	src/client/client.c	if (t.ticket_len > c->limits.max_ticket_bytes) {	if (0) {	testNegative
client-ticket-cap-edge	src/client/client.c	if (t.ticket_len > c->limits.max_ticket_bytes) {	if (t.ticket_len >= c->limits.max_ticket_bytes) {	testNegative
client-keep-needs-res	src/client/client.c	if (!c->sec.schedule.has_res) {	if (0) {	testResume
server-issue-needs-res	src/server/server.c	if (!c->sec.schedule.has_res) {	if (0) {	testResume
server-issue-size	src/server/server.c	  if (need > c->limits.max_ticket_bytes) {	  if (0) {	testResume
server-issue-size-edge	src/server/server.c	  if (need > c->limits.max_ticket_bytes) {	  if (need >= c->limits.max_ticket_bytes) {	testResume
server-binder-second-hello	src/server/server.c	if (r->active) {\n    result = verify_binder(c, \&o, r, msg);	if (r->active \&\& !second) {\n    result = verify_binder(c, \&o, r, msg);	testResume
ticket-open-len-min-edge	src/session/ticket.c	len < GTLS_TICKET_MIN \|\|	len <= GTLS_TICKET_MIN \|\|	testTicket
ticket-open-len-max	src/session/ticket.c	len < GTLS_TICKET_MIN \|\| len > GTLS_TICKET_WIRE_MAX) {	len < GTLS_TICKET_MIN) {	testTicket
ticket-open-len-max-edge	src/session/ticket.c	len > GTLS_TICKET_WIRE_MAX) {	len >= GTLS_TICKET_WIRE_MAX) {	testTicket
ticket-state-psk-len	src/session/ticket.c	t->psk_len != gtls_hash_len(gtls_suite_hash(t->suite))	0	testTicket
ticket-state-lifetime-edge	src/session/ticket.c	if (t->lifetime > GTLS_TICKET_LIFETIME_MAX) {	if (t->lifetime >= GTLS_TICKET_LIFETIME_MAX) {	testTicket
ticket-fresh-lifetime-edge	src/session/ticket.c	if (p->lifetime > GTLS_TICKET_LIFETIME_MAX) {\n    return 0;	if (p->lifetime >= GTLS_TICKET_LIFETIME_MAX) {\n    return 0;	testTicket
ticket-fresh-future-edge	src/session/ticket.c	if (elapsed_s > GTLS_TICKET_AGE_WINDOW_MAX) {	if (elapsed_s >= GTLS_TICKET_AGE_WINDOW_MAX) {	testTicket
ticket-fresh-future-sign	src/session/ticket.c	server_ms = -(int64_t)(elapsed_s * 1000u);	server_ms = (int64_t)(elapsed_s * 1000u);	testTicket
ticket-sealing-not-before-edge	src/session/ticket.c	if (keys[i].not_before <= now \&\& now < keys[i].not_after \&\&	if (keys[i].not_before < now \&\& now < keys[i].not_after \&\&	testTicket
session-min-length	src/session/session.c	if (len < FIXED_PREFIX + 1u + 1u + 1u + 1u + 2u + IDENTITY_LEN + REV_FIXED +\n          GSEC_SHA256_DIGEST_LEN) {	if (0) {	testTicket	SessionBlob.EveryPrefixOfAGoodBlobWithAValidDigestIsRefused:SessionBlob.EachLengthAndEachFieldIsCheckedOnItsOwnUnderAValidDigest	valgrind
session-host-room	src/session/session.c	if (len - at < host_len + 1u) {	if (0) {	testTicket	SessionBlob.EveryPrefixOfAGoodBlobWithAValidDigestIsRefused:SessionBlob.EachLengthAndEachFieldIsCheckedOnItsOwnUnderAValidDigest:SessionBlob.TheIdentityAndTheLengthsAreCheckedUnderAValidDigest	valgrind
session-alpn-room	src/session/session.c	if (len - at < alpn_len + 1u) {	if (0) {	testTicket	SessionBlob.EveryPrefixOfAGoodBlobWithAValidDigestIsRefused:SessionBlob.EachLengthAndEachFieldIsCheckedOnItsOwnUnderAValidDigest	valgrind
session-psk-room	src/session/session.c	if (len - at < secret_len + 1u) {	if (0) {	testTicket	SessionBlob.EveryPrefixOfAGoodBlobWithAValidDigestIsRefused:SessionBlob.EachLengthAndEachFieldIsCheckedOnItsOwnUnderAValidDigest	valgrind
session-ticket-empty	src/session/session.c	sid_len == 0 \&\& ticket_len != 0;	sid_len == 0;	testTicket
session-host-empty	src/session/session.c	!blob_fields_ok(p, secret_len, sid_len, ticket_len) \|\| host_len == 0 \|\|	!blob_fields_ok(p, secret_len, sid_len, ticket_len) \|\|	testTicket
session-suite-none	src/session/session.c	return hash != GTLS_HASH_NONE \&\& secret_len	return secret_len	testTicket
session-lifetime-edge	src/session/session.c	r32(p + AT_LIFETIME) > GTLS_TICKET_LIFETIME_MAX \|\|	r32(p + AT_LIFETIME) >= GTLS_TICKET_LIFETIME_MAX \|\|	testTicket
session-blob-bound-edge	src/session/session.c	if (len > FIXED_PREFIX + 1u + 255u	if (len >= FIXED_PREFIX + 1u + 255u	testTicket
session-name-fold-a	src/session/session.c	if (x >= 'A' \&\& x <= 'Z') {	if (0) {	testResume
session-name-fold-b	src/session/session.c	if (y >= 'A' \&\& y <= 'Z') {	if (0) {	testResume
session-name-fold-a-low	src/session/session.c	if (x >= 'A' \&\& x <= 'Z') {	if (x >= '@' \&\& x <= 'Z') {	testResume
session-name-fold-a-high	src/session/session.c	if (x >= 'A' \&\& x <= 'Z') {	if (x >= 'A' \&\& x <= '[') {	testResume
session-name-fold-b-low	src/session/session.c	if (y >= 'A' \&\& y <= 'Z') {	if (y >= '@' \&\& y <= 'Z') {	testResume
session-name-fold-b-high	src/session/session.c	if (y >= 'A' \&\& y <= 'Z') {	if (y >= 'A' \&\& y <= '[') {	testResume
early-label	src/schedule/schedule.c	"c e traffic"	"c e traffiq"	testEarly	EarlyKat.*
early-traffic-stage	src/schedule/schedule.c	if (s == NULL \|\| s->stage != 1 \|\| th_client_hello == NULL) {	if (s == NULL \|\| th_client_hello == NULL) {	testEarly	EarlyKat.*
early-msg-builder-psk	src/msg/msg.c	(p->early_data \&\& p->psk == NULL) \|\|	0 \|\|	testEarly	EarlyKat.*
early-msg-hello-ext	src/msg/msg.c	  if (p->early_data) {\n    ext_begin(out, GTLS_EXT_EARLY_DATA, \&at);\n    gtls_buf_end(out, at, 2);\n  }\n  if (p->post_handshake_auth) {	  if (p->post_handshake_auth) {	testEarly	EarlyKat.*
early-msg-retry-drop	src/msg/msg.c	    if (e->type == GTLS_EXT_EARLY_DATA) {\n      continue; /* the second hello offers none (section 4.2.10) */\n    }\n		testEarly	EarlyKat.*
early-msg-ee-empty	src/msg/msg.c	    if (e->len != 0) {\n      return GTLS_ERR_CORRUPT;\n    }\n    ee.has_early_data = 1;	    ee.has_early_data = 1;	testEarly	EarlyKat.*
early-msg-ee-build	src/msg/msg.c	  if (p->early_data) {\n    ext_begin(out, GTLS_EXT_EARLY_DATA, \&at);\n    gtls_buf_end(out, at, 2);\n  }\n  gtls_buf_end(out, ext_at, 2);\n  return finish_message(out, start);\n}\n\nGTLS_Result gtls_msg_build_certificate(	  gtls_buf_end(out, ext_at, 2);\n  return finish_message(out, start);\n}\n\nGTLS_Result gtls_msg_build_certificate(	testEarly	EarlyKat.*
early-msg-eoed-body	src/msg/msg.c	  (void)body;\n  return len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT;	  (void)body;\n  (void)len;\n  return GTLS_OK;	testEarly	EarlyKat.*
ticket-v2-written	src/session/ticket.c	        : p->max_early_data != 0 ? GTLS_TICKET_STATE_VERSION_EARLY : GTLS_TICKET_STATE_VERSION);	        : GTLS_TICKET_STATE_VERSION);	testTicket	Ticket.*
ticket-v2-allowance-read	src/session/ticket.c	      t->max_early_data = get32(plain + at);\n      at += 4;	      at += 4;	testTicket	Ticket.*
context-early-pair	src/client/context.c	(config->max_early_data != 0) != (config->anti_replay != NULL))) {	0)) {	testEarly	EarlyContext.*
context-early-limit	src/client/context.c	if (config->max_early_data > c->limits.max_early_data_bytes \|\|	if (config->max_early_data > c->limits.max_early_data_bytes + 1u \|\|	testEarly	EarlyContext.*
context-client-replay	src/client/context.c	if (config->role == GTLS_ROLE_CLIENT \&\& config->anti_replay != NULL) {	if (0) {	testEarly	EarlyContext.*
early-accept-offered	src/server/server.c	  if (!o->early_data \|\| r->index != 0 \|\| x->anti_replay == NULL \|\|	  if (r->index != 0 \|\| x->anti_replay == NULL \|\|	testEarly	EarlyRejected.*
early-accept-allowance	src/server/server.c	x->anti_replay == NULL \|\|\n      r->plain.max_early_data == 0 \|\|	x->anti_replay == NULL \|\|	testEarly	EarlyRejected.*
early-accept-alpn-len	src/server/server.c	      r->plain.alpn_len != c->alpn_selected_len \|\|\n      gsec_equal(	      gsec_equal(	testEarly	EarlyRejected.*
early-accept-alpn-bytes	src/server/server.c	      gsec_equal(r->plain.alpn, c->alpn_selected, c->alpn_selected_len) != GSEC_OK) {	      0) {	testEarly	EarlyRejected.*
early-accept-verdict	src/server/server.c	  return verdict == 1;	  return verdict != 0;	testEarly	EarlyRejected.*
early-accept-id	src/server/server.c	  if (gsec_sha256(en->identity, en->identity_len, offer.ticket_id) != GSEC_OK) {	  if (gsec_sha256(en->identity, en->identity_len - 1u, offer.ticket_id) != GSEC_OK) {	testEarly	Early.*
early-accept-age	src/server/server.c	  offer.age_ms = en->age - r->plain.age_add;	  offer.age_ms = en->age;	testEarly	Early.*
early-accept-issued	src/server/server.c	  offer.issued = r->plain.issued;	  offer.issued = 0;	testEarly	Early.*
early-tls-offer-now	src/server/server.c	  offer.now = now;	  offer.now = r->plain.issued;\n  (void)now;	testEarly	Early.*		Early.TheCallbackIsToldTheProtocolSelectedAndTheTimeOfTheFeed
early-tls-offer-alpn	src/server/server.c	  offer.alpn_len = c->alpn_selected_len;	  offer.alpn_len = c->alpn_selected_len;\n  if (o->alpn_count != 0) {\n    offer.alpn = o->alpn[0].p;\n    offer.alpn_len = o->alpn[0].len;\n  }	testEarly	Early.*		Early.TheCallbackIsToldTheProtocolSelectedAndTheTimeOfTheFeed
early-tls-offer-alpn-len	src/server/server.c	  offer.alpn_len = c->alpn_selected_len;	  offer.alpn_len = c->alpn_selected_len != 0 ? c->alpn_selected_len - 1u : 0;	testEarly	Early.*		Early.TheCallbackIsToldTheProtocolSelectedAndTheTimeOfTheFeed
early-accept-cap	src/server/server.c	    uint32_t cap = r->plain.max_early_data < c->context->max_early_data\n        ? r->plain.max_early_data : c->context->max_early_data;	    uint32_t cap = r->plain.max_early_data;	testEarly	EarlyLimits.*
early-accept-skip-off	src/server/server.c	    c->early_skip = 0; /* the records that follow are opened, not skipped */	    (void)0;	testEarly	EarlyEnd.*
early-server-status	src/server/server.c	    c->early_status = o.early_data ? GTLS_EARLY_REJECTED : GTLS_EARLY_NONE;	    c->early_status = GTLS_EARLY_NONE;	testEarly	EarlyRejected.*
early-server-reserve	src/server/server.c	    result = gtls_buf_reserve(\&c->early_in, cap); /* once: taking early records never allocates */\n    if (result != GTLS_OK) {\n      return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n    }\n		testWipe	WipeEarly.EachEarlyBufferTakesItsWholeAllowanceOnce
early-server-ee	src/server/server.c	  ee.early_data = early;	  ee.early_data = 0;	testEarly	Early.*
early-server-secret	src/server/server.c	  if (result == GTLS_OK \&\& early) {\n    result = gtls_schedule_early_traffic(\&c->sec.schedule, k->th_ch);\n  }\n		testEarly	Early.*
early-server-transcript	src/server/server.c	    result = gtls_transcript_snapshot(\&c->sec.transcript, hash, k->th_ch);	    result = GTLS_OK;	testEarly	Early.*
early-server-state	src/server/server.c	  c->state = early \&\& !c->context->omit_end_of_early_data ? GTLS_STATE_S_WAIT_EOED\n      : c->cert_requested ? GTLS_STATE_S_WAIT_CERT : GTLS_STATE_S_WAIT_FIN;	  (void)early;\n  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT : GTLS_STATE_S_WAIT_FIN;	testEarly	EarlyEnd.*
early-eoed-state	src/server/server.c	  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT : GTLS_STATE_S_WAIT_FIN;\n  return GTLS_OK;\n}\n\nstatic GTLS_Result on_client_finished_inner(	  return GTLS_OK;\n}\n\nstatic GTLS_Result on_client_finished_inner(	testEarly	EarlyEnd.*
early-eoed-transcript	src/server/server.c	  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  /* The early key has done its work: nothing is read under it again. */	  result = GTLS_OK;\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  /* The early key has done its work: nothing is read under it again. */	testEarly	Early.*
early-eoed-parse	src/server/server.c	  GTLS_Result result = gtls_msg_parse_end_of_early_data(msg + 4, msg_len - 4u);\n\n  if (result != GTLS_OK) {\n    return gtls_conn_fail_parse(c, result);\n  }	  GTLS_Result result = gtls_msg_parse_end_of_early_data(msg + 4, msg_len - 4u);\n\n  (void)result;	testEarly	EarlyEnd.*
early-eoed-type	src/server/server.c	    case GTLS_STATE_S_WAIT_EOED:\n      if (type != GTLS_HS_END_OF_EARLY_DATA) {\n        return gtls_conn_unexpected(c);\n      }\n	    case GTLS_STATE_S_WAIT_EOED:\n	testEarly	EarlyEnd.*
early-ccs-eoed	src/client/stream.c	c->state == GTLS_STATE_S_WAIT_FIN \|\|\n        c->state == GTLS_STATE_S_WAIT_EOED \|\| c->state == GTLS_STATE_S_WAIT_CERT \|\|\n        c->state == GTLS_STATE_S_WAIT_CV;	c->state == GTLS_STATE_S_WAIT_FIN \|\|\n        c->state == GTLS_STATE_S_WAIT_CERT \|\|\n        c->state == GTLS_STATE_S_WAIT_CV;	testEarly	Early.*
early-ccs-after-hello	src/client/stream.c	  if (c->role == GTLS_ROLE_CLIENT \&\& c->early_status != GTLS_EARLY_NONE \&\&\n      c->context->middlebox_compat \&\& c->hello_flushed) {	  if (0) {	testEarly	Early.*
early-tls-late-read	src/client/stream.c	      if (c->state == GTLS_STATE_S_WAIT_EOED) {\n        result = on_early_data	      if (c->early_status == GTLS_EARLY_ACCEPTED) {\n        result = on_early_data	testEarly	Early*.*		EarlyEnd.TheEarlyReadEndsAtEndOfEarlyDataWhereverTheStreamIsCut
early-tls-finished-drops	src/server/server.c	  c->state = GTLS_STATE_CONNECTED;\n  return gtls_server_issue_tickets(c, now);	  c->early_in.len = 0;\n  c->state = GTLS_STATE_CONNECTED;\n  return gtls_server_issue_tickets(c, now);	testEarly	Early*.*		EarlyEnd.TheEarlyReadEndsAtEndOfEarlyDataWhereverTheStreamIsCut
early-tls-pending	src/client/stream.c	  return c != NULL ? c->early_in.len : 0;	  return c != NULL ? 0 : 0;	testEarly	Early*.*		EarlyEnd.TheEarlyReadEndsAtEndOfEarlyDataWhereverTheStreamIsCut
early-reassembled-rest-dropped	src/client/stream.c	    result = process_record(c, unix_time);\n    c->rbuf.len = 0;	    result = process_record(c, unix_time);\n    c->rbuf.len = 0;\n    if (pos == take \&\& have != 0 \&\& c->early_used != 0 \&\& c->state == GTLS_STATE_S_WAIT_EOED) {\n      *consumed = len; /* the rest of this call is lost */\n      return result;\n    }	testEarly	EarlyEnd.TheEarlyReadGivesEveryByteWhereverTheFirstFlightIsCut
early-cost	src/client/stream.c	  size_t cost = n != 0 ? n : 1u;	  size_t cost = n;	testEarly	EarlyLimits.*
early-allowance-edge	src/client/stream.c	  if (cost > c->early_max - c->early_used) {	  if (cost >= c->early_max - c->early_used) {	testEarly	EarlyLimits.*
early-partial-message	src/client/stream.c	  if (c->in.len != 0) {\n    return gtls_conn_unexpected(c);\n  }\n  if (cost > c->early_max - c->early_used) {	  if (cost > c->early_max - c->early_used) {	testEarly	EarlyEnd.*
early-diagnose-missing-end	src/client/stream.c	c->state == GTLS_STATE_S_WAIT_EOED \&\&\n        opens_under_handshake(c, header, body, blen)) {	c->state == GTLS_STATE_S_WAIT_EOED \&\& 0) {	testEarly	EarlyEnd.*
early-secret-direction	src/client/client.c	    if (!c->sec.schedule.has_e \|\| (direction == GTLS_DIR_WRITE) != (c->role == GTLS_ROLE_CLIENT)) {	    if (!c->sec.schedule.has_e) {	testEarly	EarlyEnd.*
early-secret-exists	src/client/client.c	    if (!c->sec.schedule.has_e \|\| (direction == GTLS_DIR_WRITE) != (c->role == GTLS_ROLE_CLIENT)) {	    if ((direction == GTLS_DIR_WRITE) != (c->role == GTLS_ROLE_CLIENT)) {	testEarly	EarlyEnd.*
early-offer-context	src/client/client.c	  p_early = o13 != NULL \&\& o13->max_early_data != 0 \&\&\n      c->context->max_early_data != 0 \&\& !c->decline_early;	  p_early = o13 != NULL \&\& o13->max_early_data != 0 \&\& !c->decline_early;	testEarly	EarlyRejected.*
early-offer-allowance	src/client/client.c	  p_early = o13 != NULL \&\& o13->max_early_data != 0 \&\&\n      c->context->max_early_data != 0 \&\& !c->decline_early;	  p_early = o13 != NULL \&\& c->context->max_early_data != 0 \&\& !c->decline_early;	testEarly	EarlyContext.*:EarlyRejected.*
early-client-cap	src/client/client.c	  c->early_max = o->max_early_data < c->context->max_early_data\n      ? o->max_early_data : c->context->max_early_data;	  c->early_max = o->max_early_data;	testEarly	EarlyClient.*
early-client-reserve	src/client/client.c	  result = gtls_buf_reserve(\&c->early_sent, c->early_max);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n		testWipe	WipeEarly.EachEarlyBufferTakesItsWholeAllowanceOnce
early-client-th	src/client/client.c	  result = gtls_transcript_snapshot(\&c->sec.transcript, hash, c->scratch.th);\n  if (result == GTLS_OK) {\n    result = gtls_schedule_early_psk(	  memset(c->scratch.th, 0, sizeof c->scratch.th);\n  result = GTLS_OK;\n  if (result == GTLS_OK) {\n    result = gtls_schedule_early_psk(	testEarly	Early.*
early-client-hrr	src/client/client.c	  if (c->early_status == GTLS_EARLY_PENDING) {\n    /* The second ClientHello offers none	  if (0) {\n    /* The second ClientHello offers none	testEarly	EarlyClient.*
early-client-no-psk	src/client/client.c	  } else if (c->early_status == GTLS_EARLY_PENDING) {\n    reject_early(c);	  } else if (0) {\n    reject_early(c);	testEarly	EarlyClient.*
early-client-unoffered	src/client/client.c	  if (ee.has_early_data \&\& c->early_status != GTLS_EARLY_PENDING) {	  if (0) {	testEarly	EarlyClientChecks.*
early-client-accepts-only-if-told	src/client/client.c	    if (!ee.has_early_data) {\n      reject_early(c);	    if (0) {\n      reject_early(c);	testEarly	EarlyRejected.*
early-client-alpn	src/client/client.c	        c->alpn_selected_len != c->early_alpn_len \|\|\n        gsec_equal(c->alpn_selected, c->early_alpn, c->early_alpn_len) != GSEC_OK) {	        0) {	testEarly	EarlyClientChecks.*
early-client-eoed-queue	src/client/client.c	      result = gtls_conn_queue(c, GTLS_EPOCH_EARLY, eoed.data, eoed.len);	      result = GTLS_OK;	testEarly	Early.*
early-client-eoed-transcript	src/client/client.c	      result = gtls_transcript_update(\&c->sec.transcript, eoed.data, eoed.len);	      result = GTLS_OK;	testEarly	Early.*
early-client-resnapshot	src/client/client.c	    if (result == GTLS_OK) {\n      result = gtls_transcript_snapshot(\&c->sec.transcript, hash, c->scratch.th);\n    }\n  }\n  /* Asked for a certificate	    }\n  /* Asked for a certificate	testEarly	Early.*
early-client-suite	src/client/stream.c	      ? (uint32_t)c->early_suite : (uint32_t)c->suite;	      ? (uint32_t)c->suite : (uint32_t)c->suite;	testEarly	Early.*
early-issue-allowance	src/server/server.c	p->max_early_data = x->max_early_data;	p->max_early_data = 0;	testEarly	Early.*
early-issue-extension	src/server/server.c	t.early_data = p->max_early_data != 0;	t.early_data = 0;	testEarly	Early.*
early-fail-wipe-server	src/client/client.c	    if (c->early_in.data != NULL) {\n      (void)gsec_wipe(c->early_in.data, c->early_in.cap);\n    }\n		testWipe	WipeEarly.*
early-fail-wipe-client	src/client/client.c	    if (c->early_sent.data != NULL) {\n      (void)gsec_wipe(c->early_sent.data, c->early_sent.cap);\n    }\n		testEarly	EarlyEnd.*
early-read-role	src/client/stream.c	  if (c->role != GTLS_ROLE_SERVER \|\| stream_ready(c) != GTLS_OK) {	  if (stream_ready(c) != GTLS_OK) {	testEarly	EarlyClient.*
early-resend-status	src/client/stream.c	  if (c->role != GTLS_ROLE_CLIENT \|\| c->early_status != GTLS_EARLY_REJECTED) {	  if (c->role != GTLS_ROLE_CLIENT) {	testEarly	EarlyClient.*
early-write-limit	src/client/stream.c	  if (len > c->early_max - c->early_used) {	  if (len > c->early_max - c->early_used + 1u) {	testEarly	EarlyClient.*
early-write-state	src/client/stream.c	  if (c->role != GTLS_ROLE_CLIENT \|\| c->early_status != GTLS_EARLY_PENDING \|\|\n      c->state != GTLS_STATE_WAIT_SH) {	  if (c->role != GTLS_ROLE_CLIENT \|\| c->early_status != GTLS_EARLY_PENDING) {	testEarly	EarlyClient.*
early-accept-first-psk	src/server/server.c	  if (!o->early_data \|\| r->index != 0 \|\| x->anti_replay == NULL \|\|	  if (!o->early_data \|\| x->anti_replay == NULL \|\|	testEarly	EarlyRejected.*
early-skip-cost	src/client/stream.c	size_t cost = body_len > GTLS_RECORD_TAG + 1u ? body_len - (GTLS_RECORD_TAG + 1u) : 1u;	size_t cost = GTLS_RECORD_HEADER + body_len;	testEarly	EarlyRejected.*
early-skip-cost-tag	src/client/stream.c	size_t cost = body_len > GTLS_RECORD_TAG + 1u ? body_len - (GTLS_RECORD_TAG + 1u) : 1u;	size_t cost = body_len > GTLS_RECORD_TAG ? body_len - GTLS_RECORD_TAG : 1u;	testPsk	EarlySkip.*
early-skip-cost-min	src/client/stream.c	body_len - (GTLS_RECORD_TAG + 1u) : 1u;	body_len - (GTLS_RECORD_TAG + 1u) : 0u;	testEarly	EarlyRejected.*
early-skip-budget	src/client/stream.c	  if (c->context->max_early_data > budget) {	  if (0) {	testEarly	EarlyRejected.*
early-accept-cap-ticket	src/server/server.c	    uint32_t cap = r->plain.max_early_data < c->context->max_early_data\n        ? r->plain.max_early_data : c->context->max_early_data;	    uint32_t cap = c->context->max_early_data;	testEarly	EarlyLimits.*
early-client-suite-equal	src/client/client.c	c->suite != c->early_suite \|\|	0 \|\|	testEarly	EarlyClientChecks.*
psk-hash-check	src/client/client.c	if (sh.psk_identity != 0 \|\| gtls_suite_hash(sh.suite) != offered_hash(c)) {	if (sh.psk_identity != 0) {	testEarly	EarlyClientChecks.*
ticket-early-extension-end	src/msg/msg.c	      result = gtls_reader_bytes(\&er, 4, \&p);\n      if (result == GTLS_OK) {\n        result = gtls_reader_end(\&er);\n      }	      result = gtls_reader_bytes(\&er, 4, \&p);	testMsg	NewSessionTicket.*
early-read-overrun	src/client/stream.c	c->early_in.len < cap ? c->early_in.len : cap;	c->early_in.len < cap + 1u ? c->early_in.len : cap + 1u;	testEarly	EarlyRead.*
early-resend-overrun	src/client/stream.c	c->early_sent.len < cap ? c->early_sent.len : cap;	c->early_sent.len < cap + 1u ? c->early_sent.len : cap + 1u;	testEarly	EarlyRead.*
early-read-wipe	src/client/stream.c	    (void)gsec_wipe(c->early_in.data + keep, take);\n	    (void)keep;\n	testEarly	EarlyRead.*
early-resend-wipe	src/client/stream.c	    (void)gsec_wipe(c->early_sent.data + keep, take); /* the stale copy the move left */\n	    (void)keep;\n	testEarly	EarlyRead.*
alert-empty	src/client/stream.c	  if (n == 0) {\n    /* An empty alert record is unexpected_message	  if (0) {\n    /* An empty alert record is unexpected_message	testStream	Stream.AnEmpty*
alert-empty-tls12-server	src/client/stream.c	  if (n == 0) {\n    /* An empty alert record is unexpected_message	  if (0) {\n    /* An empty alert record is unexpected_message	testServer12	Server12After.AnEmptyAlertIsUnexpectedAndOneOfTheWrongSizeMalformed
alert-empty-tls12-client	src/client/stream.c	  if (n == 0) {\n    /* An empty alert record is unexpected_message	  if (0) {\n    /* An empty alert record is unexpected_message	testClient12	Records12.AlertsUnderKeysFollowTheLevelRules
interleave12-data-server	src/client/stream.c	(c->in.len != 0 \&\& c->version != 0x0303u)) {	c->in.len != 0) {	testServer12	Server12After.DataAndAlerts*
interleave12-data-client	src/client/stream.c	(c->in.len != 0 \&\& c->version != 0x0303u)) {	c->in.len != 0) {	testClient12	Records12.DataAndAlerts*
interleave12-alert-server	src/client/stream.c	      return on_alert(c, pt, pt_len, keyed);	      if (c->in.len != 0) {\n        return gtls_conn_unexpected(c);\n      }\n      return on_alert(c, pt, pt_len, keyed);	testServer12	Server12After.DataAndAlerts*
interleave12-alert-client	src/client/stream.c	      return on_alert(c, pt, pt_len, keyed);	      if (c->in.len != 0) {\n        return gtls_conn_unexpected(c);\n      }\n      return on_alert(c, pt, pt_len, keyed);	testClient12	Records12.DataAndAlerts*
early-write-zero	src/client/stream.c	  if (len == 0) {\n    return GTLS_OK;\n  }\n  /* The ClientHello goes first, and the dummy record after it. */	  /* The ClientHello goes first, and the dummy record after it. */	testEarly	Early.*
early-eoed-in-handshake	src/server/server.c	    case GTLS_STATE_S_WAIT_FIN:\n      if (type != GTLS_HS_FINISHED) {	    case GTLS_STATE_S_WAIT_FIN:\n      if (type != GTLS_HS_FINISHED \&\& type != GTLS_HS_END_OF_EARLY_DATA) {	testEarly	EarlyEnd.*
early-feed-ends-epoch	src/client/client.c	if (len > 0 \&\& (gtls_conn_expected_epoch(c->state) != gtls_conn_expected_epoch(before) \|\|	if (len > 0 \&\& (0 \|\|	testEarly	EarlyEnd.EndOfEarlyDataAndFinishedInOneEarlyRecord*
early-reject-wr	src/client/client.c	    (void)gsec_wipe(\&c->sec.wr, sizeof c->sec.wr);\n    (void)gsec_wipe(c->sec.wr_secret	    (void)gsec_wipe(c->sec.wr_secret	testEarly	EarlyClient.*
early-reject-wr-secret	src/client/client.c	    (void)gsec_wipe(c->sec.wr_secret, sizeof c->sec.wr_secret);\n    c->wr_epoch = GTLS_EPOCH_INITIAL;	    c->wr_epoch = GTLS_EPOCH_INITIAL;	testEarly	EarlyClient.*
early-reject-secret	src/client/client.c	  (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);\n  c->sec.schedule.has_e = 0;\n  if (c->wr_epoch == GTLS_EPOCH_EARLY) {	  c->sec.schedule.has_e = 0;\n  if (c->wr_epoch == GTLS_EPOCH_EARLY) {	testEarly	EarlyClient.*
early-client-eoed-wipe	src/client/client.c	    (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);\n    c->sec.schedule.has_e = 0;\n    if (result == GTLS_OK) {	    c->sec.schedule.has_e = 0;\n    if (result == GTLS_OK) {	testEarly	EarlyEnd.*
early-client-eoed-has-e	src/client/client.c	    c->sec.schedule.has_e = 0;\n    if (result == GTLS_OK) {	    if (result == GTLS_OK) {	testEarly	EarlyEnd.*
early-client-pin	src/client/client.c	      result = gtls_stream_pin_early(c);	      result = GTLS_OK;	testEarly	Early.*
early-server-eoed-wipe	src/server/server.c	  (void)gsec_wipe(c->sec.schedule.c_e, sizeof c->sec.schedule.c_e);\n  c->sec.schedule.has_e = 0;\n  (void)gsec_wipe(\&c->sec.rd	  c->sec.schedule.has_e = 0;\n  (void)gsec_wipe(\&c->sec.rd	testEarly	EarlyEnd.*
early-server-eoed-has-e	src/server/server.c	  c->sec.schedule.has_e = 0;\n  (void)gsec_wipe(\&c->sec.rd, sizeof c->sec.rd);	  (void)gsec_wipe(\&c->sec.rd, sizeof c->sec.rd);	testEarly	EarlyEnd.*
early-server-eoed-rd	src/server/server.c	  (void)gsec_wipe(\&c->sec.rd, sizeof c->sec.rd);\n  (void)gsec_wipe(c->sec.rd_secret	  (void)gsec_wipe(c->sec.rd_secret	testEarly	EarlyEnd.*
early-server-eoed-rd-secret	src/server/server.c	  (void)gsec_wipe(c->sec.rd_secret, sizeof c->sec.rd_secret);\n  c->rd_epoch = GTLS_EPOCH_INITIAL;	  c->rd_epoch = GTLS_EPOCH_INITIAL;	testEarly	EarlyEnd.*
early-close-window	src/client/stream.c	  if (c->wr_epoch == GTLS_EPOCH_EARLY \&\& c->state != GTLS_STATE_CONNECTED) {	  if (0) {	testEarly	EarlyClose.*
early-close-connected	src/client/stream.c	c->wr_epoch == GTLS_EPOCH_EARLY \&\& c->state != GTLS_STATE_CONNECTED	c->wr_epoch == GTLS_EPOCH_EARLY	testEarly	EarlyClose.*
early-close-discard	src/client/stream.c	    wipe_buf(\&c->wire);\n    c->wire.len = 0;\n	    (void)0;\n	testEarly	EarlyClose.*
early-close-report	src/client/stream.c	    return gtls_conn_fail(c, GTLS_ERR_CLOSED, GTLS_ALERT_NONE);	    return GTLS_OK;	testEarly	EarlyClose.*
ccs-once	src/client/stream.c	  if (c->ccs_sent) {\n    return GTLS_OK;\n  }\n  c->ccs_sent = 1;	  c->ccs_sent = 1;	testEarly	Early.*
fuzz-early-client-suite-equal	src/client/client.c	c->suite != c->early_suite \|\|	0 \|\|	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-ee-alpn-offered	src/client/client.c	    if (!offered_alpn(c, ee.alpn, ee.alpn_len)) {	    if (0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-ee-unoffered	src/client/client.c	  if (ee.has_early_data \&\& c->early_status != GTLS_EARLY_PENDING) {	  if (0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-alpn-tickets	src/client/client.c	        c->alpn_selected_len != c->early_alpn_len \|\|\n        gsec_equal(c->alpn_selected, c->early_alpn, c->early_alpn_len) != GSEC_OK) {	        0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-diagnose-missing-end	src/client/stream.c	c->state == GTLS_STATE_S_WAIT_EOED \&\&\n        opens_under_handshake(c, header, body, blen)) {	c->state == GTLS_STATE_S_WAIT_EOED \&\& 0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-close-window	src/client/stream.c	  if (c->wr_epoch == GTLS_EPOCH_EARLY \&\& c->state != GTLS_STATE_CONNECTED) {	  if (0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-write-limit	src/client/stream.c	  if (len > c->early_max - c->early_used) {\n    return GTLS_ERR_LIMIT;\n  }\n  if (len == 0) {	  if (0) {\n    return GTLS_ERR_LIMIT;\n  }\n  if (len == 0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-write-zero	src/client/stream.c	  if (len == 0) {\n    return GTLS_OK;\n  }\n  /* The ClientHello goes first, and the dummy record after it. */	  /* The ClientHello goes first, and the dummy record after it. */	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-early-pin	src/client/client.c	      result = gtls_stream_pin_early(c);	      result = GTLS_OK;	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
limit-zero-const	src/core/core.c	  } else if (out->field == GTLS_LIMIT_ZERO) { \	  } else if (0) { \	testCore	Limits.AZeroCap*
limit-zero-padding	src/core/core.c	  GTLS_RESOLVE_ZERO(max_record_padding)	  GTLS_RESOLVE(max_record_padding)	testStream	Stream.AZeroPaddingCap*
limit-zero-key-updates	src/core/core.c	  GTLS_RESOLVE_ZERO(max_key_updates)	  GTLS_RESOLVE(max_key_updates)	testStream	KeyUpdate.AZeroCap*
limit-zero-ticket-bytes	src/core/core.c	  GTLS_RESOLVE_ZERO(max_ticket_bytes)	  GTLS_RESOLVE(max_ticket_bytes)	testNegative	Limits.AZeroTicketCap*
limit-zero-cookie	src/core/core.c	  GTLS_RESOLVE_ZERO(max_cookie_bytes)	  GTLS_RESOLVE(max_cookie_bytes)	testMsg	ServerHello.AZeroCookieCap*
limit-zero-early-bytes	src/core/core.c	  GTLS_RESOLVE_ZERO(max_early_data_bytes)	  GTLS_RESOLVE(max_early_data_bytes)	testEarly	EarlyContext.AZeroLimit*
limit-zero-early-skip	src/core/core.c	  GTLS_RESOLVE_ZERO(max_early_skip_bytes)	  GTLS_RESOLVE(max_early_skip_bytes)	testEarly	EarlyRejected.AZeroSkip*
quic-client-eoed	src/client/client.c	c->early_status == GTLS_EARLY_ACCEPTED \&\&\n      !c->context->omit_end_of_early_data) {	c->early_status == GTLS_EARLY_ACCEPTED) {	testEarly	QuicNoEndOfEarlyData.*
quic-server-wait	src/server/server.c	early \&\& !c->context->omit_end_of_early_data ?	early ?	testEarly	QuicNoEndOfEarlyData.*
quic-secret-wipe	src/client/client.c	  if (c->context->omit_end_of_early_data \&\& c->sec.schedule.has_e \&\&\n      c->sec.schedule.stage >= 2) {	  if (0) {	testEarly	QuicNoEndOfEarlyData.*
quic-secret-wipe-early	src/client/client.c	      c->sec.schedule.stage >= 2) {\n    /* Nothing under QUIC	      c->sec.schedule.stage >= 1) {\n    /* Nothing under QUIC	testEarly	QuicNoEndOfEarlyData.*
quic-no-stream	src/client/stream.c	c->mode == GTLS_MODE_MESSAGE || c->context->omit_end_of_early_data	c->mode == GTLS_MODE_MESSAGE	testEarly	QuicNoEndOfEarlyData.*
quic-context-copy	src/client/context.c	  c->omit_end_of_early_data = config->omit_end_of_early_data != 0;	  c->omit_end_of_early_data = 0;	testEarly	QuicNoEndOfEarlyData.*
wipe-client-binder-th	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.binder, sizeof c->scratch.binder);	  (void)gsec_wipe(c->scratch.binder, sizeof c->scratch.binder);	testResume
wipe-client-binder	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.binder, sizeof c->scratch.binder);	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	testResume
wipe-client-early-th	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  c->early_suite	  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  c->early_suite	testEarly
wipe-client-hello-ecdhe	src/client/client.c	  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  return result;	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  return result;	testClient
wipe-client-hello-th	src/client/client.c	  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  return result;	  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);\n  return result;	testClient
wipe-client-finished-th	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n	  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n	testClient
wipe-client-finished-verify	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n	testClient
wipe-client-finished-fin	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n	testClient
wipe-server-opened-ticket	src/server/server.c	  /* The one place the opened ticket is wiped: a good one is copied into r first. */\n  (void)gsec_wipe(t, sizeof *t);	  /* (planted) */	testResume
wipe-server-binder-th	src/server/server.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, result == GTLS_ERR_MISMATCH	  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, result == GTLS_ERR_MISMATCH	testResume
wipe-server-flight-ecdhe	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.ecdhe, sizeof c->scratch.flight.ecdhe);\n	  /* planted: no wipe */\n	testServer
wipe-server-flight-th	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.th, sizeof c->scratch.flight.th);\n	  /* planted: no wipe */\n	testServer
wipe-server-flight-verify	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.verify, sizeof c->scratch.flight.verify);\n	  /* planted: no wipe */\n	testServer
wipe-server-flight-content	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.content, sizeof c->scratch.flight.content);\n	  /* planted: no wipe */\n	testServer
wipe-server-flight-sig	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.content, sizeof c->scratch.flight.content);\n  (void)gsec_wipe(c->scratch.flight.sig, sizeof c->scratch.flight.sig);\n	  (void)gsec_wipe(c->scratch.flight.content, sizeof c->scratch.flight.content);\n  /* planted: no wipe */\n	testServer
wipe-server-flight-th-ch	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.th_ch, sizeof c->scratch.flight.th_ch);\n	  /* planted: no wipe */\n	testEarly
wipe-server-resume	src/server/server.c	  gtls_ticket_plain_release(c->allocator, \&r->plain);\n  (void)gsec_wipe(r, sizeof *r);\n  return result;\n}	  gtls_ticket_plain_release(c->allocator, \&r->plain);\n  return result;\n}	testResume
wipe-server-finished-th	src/server/server.c	  /* The one place the hash is wiped, on every path out. */\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n	  /* (planted) */\n	testServer
wipe-server-issue-state	src/server/server.c	    (void)gsec_wipe(p, sizeof *p);\n    drop_wire(c, wire, wire_len);	    drop_wire(c, wire, wire_len);	testResume
wipe-server-issue-ticket	src/server/server.c	    gcu_allocator_free(c->allocator, wire);\n  }\n  (void)gsec_wipe(c->scratch.ticket_wire, sizeof c->scratch.ticket_wire);	    gcu_allocator_free(c->allocator, wire);\n  }	testResume
wipe-server-issue-iv	src/server/server.c	    (void)gsec_wipe(c->scratch.iv, sizeof c->scratch.iv);\n	  /* planted: no wipe */\n	testResume
wipe-server-issue-age	src/server/server.c	    (void)gsec_wipe(c->scratch.age, sizeof c->scratch.age);\n    if (withheld) {	    if (withheld) {	testResume
wipe-stream-record	src/client/stream.c	  if (c->rec_scratch != NULL) {\n    (void)gsec_wipe(c->rec_scratch, GTLS_RECORD_CIPHERTEXT_MAX);\n  }\n  return result;	  return result;	testStream
wipe-stream-eoed-keys	src/client/stream.c	  (void)gsec_wipe(\&c->scratch.keys, sizeof c->scratch.keys);\n  (void)gsec_wipe(c->scratch.secret, sizeof c->scratch.secret);\n	  (void)gsec_wipe(c->scratch.secret, sizeof c->scratch.secret);\n	testEarly	EarlyEnd.*
wipe-stream-eoed-secret	src/client/stream.c	  (void)gsec_wipe(\&c->scratch.keys, sizeof c->scratch.keys);\n  (void)gsec_wipe(c->scratch.secret, sizeof c->scratch.secret);\n	  (void)gsec_wipe(\&c->scratch.keys, sizeof c->scratch.keys);\n	testEarly	EarlyEnd.*
wipe-record-next-tmp	src/record/record.c	  (void)gsec_wipe(tmp, GTLS_HASH_MAX);	  (void)tmp;	testRecord
wipe-record-seal-nonce	src/record/record.c	  (void)gsec_wipe(k->nonce, sizeof k->nonce);\n  if (result == GTLS_OK) {	  if (result == GTLS_OK) {	testStream
wipe-record-open-nonce	src/record/record.c	  (void)gsec_wipe(k->nonce, sizeof k->nonce);\n  if (result != GTLS_OK) {\n    (void)gsec_wipe(pt, body);	  if (result != GTLS_OK) {\n    (void)gsec_wipe(pt, body);	testStream
wipe-schedule-derived-hs	src/schedule/schedule.c	  (void)gsec_wipe(s->derived, sizeof s->derived);\n  if (result != GTLS_OK) {\n    gtls_schedule_wipe(s);\n    return result;\n  }\n  s->stage = 2;	  if (result != GTLS_OK) {\n    gtls_schedule_wipe(s);\n    return result;\n  }\n  s->stage = 2;	testClient
wipe-schedule-derived-master	src/schedule/schedule.c	  (void)gsec_wipe(s->derived, sizeof s->derived);\n  if (result != GTLS_OK) {\n    gtls_schedule_wipe(s);\n    return result;\n  }\n  s->stage = 3;	  if (result != GTLS_OK) {\n    gtls_schedule_wipe(s);\n    return result;\n  }\n  s->stage = 3;	testClient
wipe-schedule-finished-key	src/schedule/schedule.c	  (void)gsec_wipe(m->fkey, sizeof m->fkey);\n  return result;	  return result;	testSchedule
wipe-schedule-finished-want	src/schedule/schedule.c	GTLS_ERR_FINISHED : gtls_from_gsec(same));\n  }\n  (void)gsec_wipe(m->want, sizeof m->want);	GTLS_ERR_FINISHED : gtls_from_gsec(same));\n  }	testSchedule
wipe-schedule-binder-want	src/schedule/schedule.c	GTLS_ERR_MISMATCH : gtls_from_gsec(same));\n  }\n  (void)gsec_wipe(m->want, sizeof m->want);	GTLS_ERR_MISMATCH : gtls_from_gsec(same));\n  }	testResume
wipe-schedule-binder-early	src/schedule/schedule.c	  gtls_schedule_wipe(\&m->schedule);\n  (void)gsec_wipe(m->bkey, sizeof m->bkey);	  (void)gsec_wipe(m->bkey, sizeof m->bkey);	testResume
wipe-schedule-binder-key	src/schedule/schedule.c	  gtls_schedule_wipe(\&m->schedule);\n  (void)gsec_wipe(m->bkey, sizeof m->bkey);	  gtls_schedule_wipe(\&m->schedule);	testResume
wipe-ticket-seal-aad	src/session/ticket.c	  /* The one place the additional data is wiped, on every path out. */\n  (void)gsec_wipe(w->aad, sizeof w->aad);\n  return result;\n}\n\nstatic uint16_t get16(	  return result;\n}\n\nstatic uint16_t get16(	testTicket
wipe-ticket-open-plain	src/session/ticket.c	  (void)gsec_wipe(w->plain, sizeof w->plain);\n  (void)gsec_wipe(w->aad, sizeof w->aad);\n  (void)gsec_wipe(\&w->decoded, sizeof w->decoded);\n	  (void)gsec_wipe(w->aad, sizeof w->aad);\n  (void)gsec_wipe(\&w->decoded, sizeof w->decoded);\n	testTicket
wipe-ticket-open-aad	src/session/ticket.c	  (void)gsec_wipe(w->plain, sizeof w->plain);\n  (void)gsec_wipe(w->aad, sizeof w->aad);\n  (void)gsec_wipe(\&w->decoded, sizeof w->decoded);\n	  (void)gsec_wipe(w->plain, sizeof w->plain);\n  (void)gsec_wipe(\&w->decoded, sizeof w->decoded);\n	testTicket
wipe-ticket-open-decoded	src/session/ticket.c	  (void)gsec_wipe(w->plain, sizeof w->plain);\n  (void)gsec_wipe(w->aad, sizeof w->aad);\n  (void)gsec_wipe(\&w->decoded, sizeof w->decoded);\n	  (void)gsec_wipe(w->plain, sizeof w->plain);\n  (void)gsec_wipe(w->aad, sizeof w->aad);\n	testTicket
cert-oom-mapped	src/client/verify.c	    case GCERT_ERR_OOM:\n      return GTLS_ERR_OOM;	    case GCERT_ERR_OOM:\n      return GTLS_ERR_CERT_INVALID;	testAlloc	CertificateAllocation.*
early-flush-keys-guard	src/client/stream.c	    if (c->wr_epoch != GTLS_EPOCH_EARLY) {\n      /* The client installed them	    if (0) {\n      /* The client installed them	testEarly	EarlyInternal.*
early-accept-callback	src/server/server.c	r->index != 0 \|\| x->anti_replay == NULL \|\|	r->index != 0 \|\|	testEarly	EarlyRejected.*
ctx-dup-group	src/client/context.c	if (config->groups[j] == config->groups[i]) {	if (0) {	testArgs	ContextArguments.*
ctx-dup-sigalg	src/client/context.c	if (in[j] == in[i]) {	if (0) {	testArgs	ContextArguments.*
ctx-null-alpn	src/client/context.c	if (config->alpn[i] == NULL) {	if (0) {	testArgs	ContextArguments.*
ctx-role	src/client/context.c	if (config->role != GTLS_ROLE_CLIENT \&\& config->role != GTLS_ROLE_SERVER) {	if (0) {	testArgs	ContextArguments.*
ctx-null-name	src/client/context.c	if (in->names[i] == NULL) {	if (0) {	testArgs	ContextArguments.*
server-start-failed	src/server/server.c	GTLS_Result gtls_server_start(GTLS_Conn * c) {\n  if (c->state == GTLS_STATE_FAILED) {	GTLS_Result gtls_server_start(GTLS_Conn * c) {\n  if (0) {	testArgs	ConnectionArguments.*
set-session-failed	src/session/session.c	  if (c->state == GTLS_STATE_FAILED) {\n    return GTLS_ERR_FAILED;\n  }\n  if (c->role != GTLS_ROLE_CLIENT \|\| c->state != GTLS_STATE_NEW	  if (c->role != GTLS_ROLE_CLIENT \|\| c->state != GTLS_STATE_NEW	testArgs	ConnectionArguments.*
cert-limit-alert	src/client/clientauth.c	    case GTLS_ERR_LIMIT:\n      return GTLS_ALERT_DECODE_ERROR;	    case GTLS_ERR_LIMIT:\n      return GTLS_ALERT_INTERNAL_ERROR;	testArgs	ConnectionArguments.*
record-seal-in-error	src/record/record.c	  if (out->err != GTLS_OK) {\n    return out->err;\n  }\n  inner_len	  inner_len	testArgs	InternalArguments.*
session-parse-oom	src/session/session.c	  if (s == NULL) {\n    return GTLS_ERR_OOM;	  if (s == NULL) {\n    return GTLS_ERR_INTERNAL;	testArgs	ConnectionArguments.*
server-sigs-list	src/server/server.c	  result = gtls_msg_parse_ch_u16_list(e, o->sigs, GTLS_CH_LIST_MAX, \&o->sig_count);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail_parse(c, result);\n  }\n  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_KEY_SHARE);	  result = gtls_msg_parse_ch_u16_list(e, o->sigs, GTLS_CH_LIST_MAX, \&o->sig_count);\n  e = gtls_msg_find_ext(ch->exts, ch->ext_count, GTLS_EXT_KEY_SHARE);	testServer	ServerHello.EveryRefusal*
server-sni-parse	src/server/server.c	    result = gtls_msg_parse_ch_server_name(e, \&o->host);\n    if (result != GTLS_OK) {\n      return gtls_conn_fail_parse(c, result);\n    }	    result = gtls_msg_parse_ch_server_name(e, \&o->host);	testServer	ServerHello.EveryRefusal*
write-output-cap	src/client/stream.c	  while (len > 0 \&\& c->wire.len < c->limits.max_output_bytes) {\n    size_t n = len < GTLS_RECORD_PLAIN_MAX ? len : GTLS_RECORD_PLAIN_MAX;\n\n    if (c->version == 0x0303u	  while (len > 0) {\n    size_t n = len < GTLS_RECORD_PLAIN_MAX ? len : GTLS_RECORD_PLAIN_MAX;\n\n    if (c->version == 0x0303u	testArgs	ConnectionArguments.*
wipe-open-success-tail	src/record/record.c	  (void)gsec_wipe(pt + i - 1u, body - (i - 1u));\n  k->seq++;	  k->seq++;	testRecord	Records.AnOpenLeaves*
wipe-open-padding-cap	src/record/record.c	if (pad > max_padding) {\n    (void)gsec_wipe(pt, body);\n    return GTLS_ERR_LIMIT;	if (pad > max_padding) {\n    return GTLS_ERR_LIMIT;	testRecord	Records.AnOpenThatFails*
wipe-open-inner-cap	src/record/record.c	if (body > GTLS_RECORD_PLAIN_MAX + 1u) {\n    (void)gsec_wipe(pt, body);\n    return GTLS_ERR_LIMIT;	if (body > GTLS_RECORD_PLAIN_MAX + 1u) {\n    return GTLS_ERR_LIMIT;	testRecord	Records.AnOpenThatFails*
tls12-key-block-seed-order	src/schedule/schedule12.c	memcpy(seed, server_random, GTLS_TLS12_RANDOM_LEN);\n  memcpy(seed + GTLS_TLS12_RANDOM_LEN, client_random,	memcpy(seed, client_random, GTLS_TLS12_RANDOM_LEN);\n  memcpy(seed + GTLS_TLS12_RANDOM_LEN, server_random,	testSchedule12	Schedule12Nist.*:Traces/Schedule12Trace.Keys*
tls12-ems-label	src/schedule/schedule12.c	"extended master secret"	"extended master secreT"	testSchedule12	Schedule12Nist.Acvp*
tls12-finished-label	src/schedule/schedule12.c	"client finished"	"server finished"	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-finished-check	src/schedule/schedule12.c	        : (same == GSEC_ERR_MISMATCH ? GTLS_ERR_FINISHED : gtls_from_gsec(same));	        : GTLS_OK;	testSchedule12	Traces/Schedule12Trace.WrongFinished*
tls12-finished-length	src/schedule/schedule12.c	if (got_len != GTLS_TLS12_VERIFY_LEN) {	if (got_len == 0) {	testSchedule12	Traces/Schedule12Trace.WrongFinished*
tls12-key-split	src/schedule/schedule12.c	memcpy(out->server_key, block + klen, klen);	memcpy(out->server_key, block, klen);	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-gcm-salt-length	src/schedule/schedule12.c	      v = 4u; /* the implicit salt, RFC 5288 section 3 */	      v = 12u;	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-prf-wipe-on-failure	src/schedule/schedule12.c	    (void)gsec_wipe(out, out_len);\n    return GTLS_ERR_INVALID;	    return GTLS_ERR_INVALID;	testSchedule12	Schedule12Args.PrfRefusesAndWipes
tls12-keys-wipe-on-failure	src/schedule/schedule12.c	  (void)gsec_wipe(out, sizeof *out);\n  if (w == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  block = w->key_block;	  if (w == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  block = w->key_block;	testSchedule12	Schedule12Args.TrafficKeysRefusesAndWipes
tls12-chacha-iv-length	src/schedule/schedule12.c	      v = 12u; /* RFC 7905 section 2 */	      v = 4u;	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-prf-chaining	src/schedule/schedule12.c	        result = mac(id, secret, secret_len, w->a, hlen, NULL, 0, NULL, 0, w->a,\n            \&w->hmac);	        result = GTLS_OK;	testSchedule12	Schedule12Nist.*
tls12-key-expansion-label	src/schedule/schedule12.c	"key expansion"	"key expansioN"	testSchedule12	Schedule12Nist.*
tls12-ems-seed	src/schedule/schedule12.c	      sizeof kExtendedMaster - 1u, session_hash, hlen, out48,	      sizeof kExtendedMaster - 1u, session_hash, hlen / 2u, out48,	testSchedule12	Schedule12Nist.Acvp*
tls12-prf-wipe-a	src/schedule/schedule12.c	(void)gsec_wipe(w->a, sizeof w->a);	(void)0;	testSchedule12	Schedule12Wipe.ThePrf*
tls12-prf-wipe-block	src/schedule/schedule12.c	(void)gsec_wipe(w->block, sizeof w->block);	(void)0;	testSchedule12	Schedule12Wipe.ThePrf*
tls12-keys-wipe-block	src/schedule/schedule12.c	(void)gsec_wipe(w->key_block, sizeof w->key_block);	(void)0;	testSchedule12	Schedule12Wipe.TheMasterSecretAndTheKeys*
tls12-finished-wipe-want	src/schedule/schedule12.c	(void)gsec_wipe(w->want, sizeof w->want);	(void)0;	testSchedule12	Schedule12Wipe.TheFinishedCheck*
tls12-explicit-from-seq	src/record/record.c	rec[GTLS_RECORD_HEADER + i] = (unsigned char)(k->seq >> (56u - 8u * i));	rec[GTLS_RECORD_HEADER + i] = 0;	testRecord12	Record12.TheExplicitPart*
tls12-aad-seq	src/record/record.c	aad[i] = (unsigned char)(seq >> (56u - 8u * i));	aad[i] = (unsigned char)(seq \& 0u);	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-aad-type	src/record/record.c	aad[8] = type_version[0];	aad[8] = GTLS_CT_APPLICATION_DATA;	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-aad-version	src/record/record.c	aad[9] = type_version[1];\n  aad[10] = type_version[2];	aad[9] = 0x03;\n  aad[10] = 0x03;	testRecord12	Traces/Record12Trace.EveryByteFlipped*
tls12-aad-length	src/record/record.c	aad[12] = (unsigned char)len;	aad[12] = (unsigned char)(len + GTLS_RECORD_TAG);	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-chacha-nonce-xor	src/record/record.c	build_nonce(k, k->nonce); /* RFC 7905 section 2 */	memcpy(k->nonce, k->iv, GTLS_IV_LEN);	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-gcm-salt	src/record/record.c	memcpy(k->nonce, k->iv, GTLS_RECORD12_SALT);	memset(k->nonce, 0, GTLS_RECORD12_SALT);	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-length-cap	src/record/record.c	if (body_len > GTLS_RECORD_PLAIN_MAX + explicit_len + GTLS_RECORD_TAG) {	if (0) {	testRecord12	Record12.TheSizeBoundsAreTheRfcs
tls12-cross-reading-12	src/record/record.c	return k->active \&\& k->version == GTLS_RECORD_V12;	return k->active;	testRecord12	Record12.TheTwoReadings*
tls12-cross-reading-13	src/record/record.c	return k->active \&\& k->version == GTLS_RECORD_V13;	return k->active;	testRecord12	Record12.TheTwoReadings*
tls12-install-seq-reset	src/record/record.c	k->seq = 0; /* a new read or write state starts at 0 (RFC 5246 section 6.1) */	k->seq = 1;	testRecord12	Record12.InstallingIs*
tls12-seal-type	src/record/record.c	if (type != GTLS_CT_ALERT \&\& type != GTLS_CT_HANDSHAKE \&\&\n      type != GTLS_CT_APPLICATION_DATA) {	if (type == 0u \|\| type > 255u) {	testRecord12	Record12.OnlyAlert*
tls12-header-length	src/record/record.c	!is12(k) \|\| (((size_t)header[3] << 8) \| header[4]) != body_len) {	!is12(k)) {	testRecord12	Record12.ArgumentsAreChecked
tls12-seal-seq-limit	src/record/record.c	if (k->seq >= k->limit) {\n    return GTLS_ERR_LIMIT; /* refused, never wrapped */\n  }\n  explicit_len	if (0) {\n    return GTLS_ERR_LIMIT; /* refused, never wrapped */\n  }\n  explicit_len	testRecord12	Record12.TheCounterAtItsLimit*
tls12-open-seq-limit	src/record/record.c	if (k->seq >= k->limit) {\n    return GTLS_ERR_LIMIT; /* refused, never wrapped */\n  }\n  n = body_len	if (0) {\n    return GTLS_ERR_LIMIT; /* refused, never wrapped */\n  }\n  n = body_len	testRecord12	Record12.TheCounterAtItsLimit*
wipe-record12-seal-nonce	src/record/record.c	(void)gsec_wipe(k->nonce, sizeof k->nonce);\n  if (result != GTLS_OK) {\n    (void)gsec_wipe(rec, total);	if (result != GTLS_OK) {\n    (void)gsec_wipe(rec, total);	testRecord12	Record12.TheNonceWorkArea*
wipe-record12-open-nonce	src/record/record.c	(void)gsec_wipe(k->nonce, sizeof k->nonce);\n  if (result != GTLS_OK) {\n    (void)gsec_wipe(pt, n);	if (result != GTLS_OK) {\n    (void)gsec_wipe(pt, n);	testRecord12	Record12.TheNonceWorkArea*
empty-record-cap	src/client/stream.c	if (++c->empty_run > c->limits.max_empty_records) {	if (0) {	testStream	Caps.*
empty-record-run-reset	src/client/stream.c	c->empty_run = 0;	(void)0;	testStream	Caps.ARunOfEmpty*
warning-alert-cap	src/client/stream.c	if (++c->warnings > c->limits.max_warning_alerts) {	if (0) {	testStream	Caps.*
key-update-run-content	src/client/stream.c	if (++c->empty_run > c->limits.max_empty_records) {	c->ku_run = 0;\n        if (++c->empty_run > c->limits.max_empty_records) {	testStream	Caps.EmptyRecordsBetweenKeyUpdates*
limits-empty-records-zero	src/core/core.c	GTLS_RESOLVE_ZERO(max_empty_records)	GTLS_RESOLVE(max_empty_records)	testCore	Limits.AZeroCap*
limits-warning-alerts-zero	src/core/core.c	GTLS_RESOLVE_ZERO(max_warning_alerts)	GTLS_RESOLVE(max_warning_alerts)	testCore	Limits.AZeroCap*
tls12-install-wipe	src/record/record.c	gtls_record_keys_wipe(k);\n  if (keys == NULL \|\|	if (keys == NULL \|\|	testRecord12	Record12.InstallRefuses*
tls12-install-lengths	src/record/record.c	if (keys->key_len != key_len \|\| keys->iv_len != iv_len) {	if (0) {	testRecord12	Record12.InstallRefuses*
tls12-short-body	src/record/record.c	if (body_len < explicit_len + GTLS_RECORD_TAG) {	if (body_len < GTLS_RECORD_TAG) {	testRecord12	Record12.TheSizeBoundsAreTheRfcs
empty-run-past-key-update	src/client/stream.c	c->key_updates++;	c->key_updates++;\n  c->empty_run = 0;	testStream	Caps.OnlyApplicationDataWithContent*
tls12-legacy-version	src/client/client.c	if (sh->legacy_version < 0x0303u) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Tls11Server
tls12-hrr-random	src/client/client.c	if (sh->is_hrr) {\n    /* The HelloRetryRequest random	if (0) {\n    /* The HelloRetryRequest random	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/HelloRetryRandom*
tls12-downgrade-sentinel	src/client/client.c	  if (sentinel == 3 \|\|\n      (sentinel == 2 \&\& (c->context->versions \& GTLS_VERSION_TLS13) != 0)) {	  if (0 \&\& sentinel) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Tls1*SentinelTo*
tls12-early-data-chosen	src/client/client.c	if (c->early_status == GTLS_EARLY_PENDING) {\n    /* Early data was sent for 1.3	if (0) {\n    /* Early data was sent for 1.3	testNegative12	Failures12.EarlyDataSentAndTls12ChosenIsAProtocolVersionError
tls12-ccs-before-hello	src/client/client.c	if (c->ccs_seen != 0) {\n    return gtls_conn_unexpected(c); /* a ChangeCipherSpec ahead of a 1.2 ServerHello */	if (0) {\n    return gtls_conn_unexpected(c); /* a ChangeCipherSpec ahead of a 1.2 ServerHello */	testNegative12	Failures12.ACcsBeforeATls12ServerHelloIsUnexpected
tls12-suite-offered	src/client/client.c	if (sh->compression != 0 \|\| !offered_suite12(c, sh->suite)) {	if (sh->compression != 0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/*Suite
tls12-compression	src/client/client.c	if (sh->compression != 0 \|\| !offered_suite12(c, sh->suite)) {	if (!offered_suite12(c, sh->suite)) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Compression
tls12-extension-set	src/client/client.c	if ((sh->flags \& ~GTLS_SH_FLAGS_TLS12) != 0 \|\|	if (0 \|\|	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/KeyShareInATls12Hello
tls12-ems-required	src/client/client.c	if ((sh->flags \& GTLS_SH_FLAG_EMS) == 0) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/NoExtendedMasterSecret
tls12-ems-empty	src/client/client.c	if (sh->ems_len != 0) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/ExtendedMasterSecretWithABody
tls12-renegotiation-info-required	src/client/client.c	if ((sh->flags \& GTLS_SH_FLAG_RENEGOTIATION) == 0) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/NoRenegotiationInfo
tls12-renegotiation-info-empty	src/client/client.c	if (sh->renegotiation_len != 1u \|\| sh->renegotiation[0] != 0) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/RenegotiationInfoNotEmpty
tls12-point-formats	src/client/client.c	if (!uncompressed) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/PointFormatsWithoutUncompressed
tls12-server-name-empty	src/client/client.c	if (sh->server_name_len != 0) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/ServerNameNotEmpty
tls12-session-id-echo	src/client/client.c	if (sh->session_id_len != 0 \&\& sh->session_id_len == c->session_id_len \&\&	if (0 \&\& sh->session_id_len == c->session_id_len \&\&	testClient12	Handshake12.TheSessionIdIsKeptAndAnEchoOfTheClientsIsRefused
tls12-leaf-fits-suite	src/client/client.c	  if (!fits) {	  if (0 \&\& !fits) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/*LeafWithA*Suite
tls12-ske-curve-offered	src/client/client.c	      !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, ske.group)) {	      0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/UnofferedCurve
tls12-ske-scheme-offered	src/client/client.c	if (!offered_u16(c, GTLS_EXT_SIGNATURE_ALGORITHMS, ske.scheme)) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/UnofferedScheme
tls12-ske-scheme-fits	src/client/client.c	      !gcert_key_scheme_fits_tls12((GCERT_SigScheme)ske.scheme, leaf.key)) {	      0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/SchemeNotFittingTheKey
tls12-ske-ecdsa-curve	src/client/client.c	(leaf.key == GCERT_X509_P384 \&\&\n          !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, GTLS_GROUP_SECP384R1))) {	0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/EcdsaKeyOnACurveNotOffered
tls12-ske-signature	src/client/client.c	if (verdict != GCERT_OK) {\n    return gtls_conn_fail(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  /* The client's key on the server's curve	if (verdict != GCERT_OK \&\& 0) {\n    return gtls_conn_fail(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  /* The client's key on the server's curve	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Sign*
tls12-ske-signed-randoms	src/client/client.c	memcpy(content, c->hello.data + 6, GTLS_TLS12_RANDOM_LEN);	memcpy(content, c->server_random, GTLS_TLS12_RANDOM_LEN);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
tls12-certificate-request	src/client/client.c	 before ServerHelloDone, at most once. */\n      if (type == GTLS_HS_CERTIFICATE_REQUEST) {\n        return gtls_client_on_certificate_request(c, msg, msg_len);\n      }\n	 before ServerHelloDone, at most once. */\n	testClientauth12	ClientAuth12Client.EveryKeyKindSignsWhatAnIndependentServerChecks
tls12-session-hash	src/client/client.c	    result = gtls_conn_absorb(c, cke.data, cke.len);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL	    (void)cke;\n  }\n  if (result == GTLS_OK) {\n    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
tls12-server-finished-check	src/client/client.c	    result = gtls_tls12_finished_check(hash, c->sec.master12, 0, c->scratch.th, verify,\n        GTLS_TLS12_VERIFY_LEN, \&c->scratch.prf12);	    (void)verify;	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/FinishedFlipped
tls12-legacy-version-above	src/client/client.c	if (sh->legacy_version != 0x0303u) {	if (0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/LegacyVersionAboveTls12
tls12-alpn-not-offered	src/client/client.c	((sh->flags \& GTLS_SH_FLAG_ALPN) != 0 \&\& !offered_ext(c, GTLS_EXT_ALPN)) \|\|	0 \|\|	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/AlpnNotOffered
tls12-sni-not-offered	src/client/client.c	((sh->flags \& GTLS_SH_FLAG_SERVER_NAME) != 0 \&\& !offered_ext(c, GTLS_EXT_SERVER_NAME)) \|\|	0 \|\|	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/ServerNameNotOffered
tls12-only-supported-versions	src/client/client.c	if ((c->context->versions \& GTLS_VERSION_TLS13) == 0) {\n      /* A 1.2-only hello	if (0) {\n      /* A 1.2-only hello	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/SupportedVersionsToAClientThatSentNone
tls12-ske-x25519-length	src/client/client.c	(ske.group == GTLS_GROUP_X25519 \&\& ske.point_len != 32u) \|\|	0 \|\|	testClient12	Handshake12.AServerKeyExchangePointOfTheWrongLengthOrFormIsRefusedBeforeItsSignatureIsRead
tls12-ske-p256-length	src/client/client.c	(ske.group == GTLS_GROUP_SECP256R1 \&\& (ske.point_len != 65u \|\| ske.point[0] != 4u)) \|\|	0 \|\|	testClient12	Handshake12.AServerKeyExchangePointOfTheWrongLengthOrFormIsRefusedBeforeItsSignatureIsRead
tls12-ske-p384-length	src/client/client.c	(ske.group == GTLS_GROUP_SECP384R1 \&\& (ske.point_len != 97u \|\| ske.point[0] != 4u))) {	0) {	testClient12	Handshake12.AServerKeyExchangePointOfTheWrongLengthOrFormIsRefusedBeforeItsSignatureIsRead
tls12-ske-ecdsa-curve-p256	src/client/client.c	(leaf.key == GCERT_X509_P256 \&\&\n          !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, GTLS_GROUP_SECP256R1)) \|\|	0 \|\|	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/P256KeyOnACurveNotOffered
tls12-flags-on-13-path	src/client/client.c	if ((sh.flags \& (GTLS_SH_FLAG_UNKNOWN \| GTLS_SH_FLAGS_TLS12)) != 0 \|\|	if ((0 \&\& (sh.flags \& (GTLS_SH_FLAG_UNKNOWN \| GTLS_SH_FLAGS_TLS12)) != 0) \|\|	testClient12	Tls13Unchanged.ATls13ServerHelloWithAnExtensionItDoesNotTakeIsRefused
sh13-unknown-offered	src/client/client.c	    if (!offered_ext(c, sh->unknown_exts[i])) {	    if (0) {	testNegative	Hellos/ServerHelloFailures.FailWithTheirOwnResultAndAlert/AnExtensionThatWasNotOffered
sh2-version-kept	src/client/client.c	    if (c->state == GTLS_STATE_WAIT_SH2) {\n      /* After a HelloRetryRequest	    if (0) {\n      /* After a HelloRetryRequest	testNegative	Retries/RetryFailures.FailWithTheirOwnResultAndAlert/SecondServerHelloWithoutSupportedVersions
pss-key-size	src/client/verify.c	  return id->rsa_em_len >= 2u * hlen + 2u;	  return hlen != 0u || id->rsa_em_len == 0u;	testServer	ServerChoice.AShortRsaKeyNeverSignsWithAPssSchemeItCannotCarry
client-ems12-recorded	src/client/client.c	  c->ems12 = 1; /* the client always offers it */	  /* the client always offers it */	testServer12	Server12Version.BothEndsReportTheirExtendedMasterSecretOnceConnected
server-ems12-recorded	src/server/server.c	  c->ems12 = 1; /* the ServerHello always echoes it */	  /* the ServerHello always echoes it */	testServer12	Server12Version.BothEndsReportTheirExtendedMasterSecretOnceConnected
hrr-psk-illegal	src/client/client.c	      (sh.is_hrr \&\& (sh.flags \& GTLS_SH_FLAG_PSK) != 0) \|\|	      0 \|\|	testResume	Resume.AHelloRetryRequestWithAPreSharedKeyIsRefusedByWhetherOneWasOffered
hrr-psk-unoffered	src/client/client.c	  if (sh->is_hrr \&\& (sh->flags \& GTLS_SH_FLAG_PSK) != 0 \&\&\n      !offered_ext(c, GTLS_EXT_PRE_SHARED_KEY)) {	  if (0) {	testNegative	Retries/RetryFailures.FailWithTheirOwnResultAndAlert/AnHrrWithAnUnofferedPreSharedKey
retried-hello-offered	src/client/client.c	  if (result == GTLS_OK) {\n    /* From here on	  if (0) {\n    /* From here on	testNegative	Retries/RetryFailures.FailWithTheirOwnResultAndAlert/ACookieInTheSecondServerHello
sh13-session-ticket-offered	src/client/client.c	    {GTLS_SH_FLAG_SESSION_TICKET, GTLS_EXT_SESSION_TICKET},	    {0, GTLS_EXT_SESSION_TICKET},	testClient12	Tls13Unchanged.ATls13ServerHelloWithAnExtensionItDoesNotTakeIsRefused
psk-modes-parse-result-no-offer	src/server/server.c	result = gtls_msg_parse_ch_psk_modes(modes, \&o->psk_dhe);\n      if (result != GTLS_OK) {	result = gtls_msg_parse_ch_psk_modes(modes, \&o->psk_dhe);\n      if (0) {	testPsk	PskOffer.AMalformedKeyExchangeModesWithNoPskIsADecodeErrorToo
leaf-key-usage-signing	src/client/verify.c	if (leaf.key_usage_set \&\& (leaf.key_usage \& GCERT_X509_KU_DIGITAL_SIGNATURE) == 0) {	if (0) {	testNegative	Chains/CertificateFailures.FailWithTheirOwnResultAndAlert/KeyUsageWithoutDigitalSignature
ee-offered-not-allowed	src/client/client.c	    if (!ee_allowed(type)) {	    if (0) {	testNegative	Flights/FlightFailures.FailWithTheirOwnResultAndAlert/KeyShareInEncryptedExtensions
tls12-ccs12-record-end	src/client/client.c	c->state == GTLS_STATE_WAIT_CCS12 \|\|	0 \|\|	testResume12	Matrix/AbbreviatedFailures.FailWithTheirOwnResultAndAlert/MoreAfterThe*InItsRecord
tls12-pms-wipe	src/client/client.c	(void)gsec_wipe(c->sec.pms12, sizeof c->sec.pms12);	(void)0;	testClient12	Handshake12.ThePremasterSecretIsWipedOnceTheMasterSecretIsMade
tls12-master-wipe	src/client/client.c	(void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);\n  c->state = GTLS_STATE_CONNECTED;	c->state = GTLS_STATE_CONNECTED;	testClient12	Handshake12.ThePremasterSecretIsWipedOnceTheMasterSecretIsMade
tls12-renegotiation-cap	src/client/client.c	if (++*count > c->limits.max_renegotiations) {	if (count == NULL) {	testClient12	Records12.AHelloRequestAfterTheHandshakeIsAnsweredWithAWarningUpToTheCap
tls12-no-renegotiation-warning	src/client/stream.c	result = gtls_stream_send_alert(c, GTLS_ALERT_WARNING, GTLS_ALERT_NO_RENEGOTIATION);	result = GTLS_OK;	testClient12	Records12.AHelloRequestAfterTheHandshakeIsAnsweredWithAWarningUpToTheCap
tls12-noreneg-deferred	src/client/stream.c	return GTLS_OK; /* the output is full: the next flush sends it */	return record_failed(c, result);	testClient12	Records12.ANoRenegotiationTheOutputHasNoRoomForWaitsForTheNextFlush
tls12-noreneg-flushed	src/client/stream.c	if (c->version == 0x0303u \&\& c->state == GTLS_STATE_CONNECTED) {	if (0) {	testClient12	Records12.ANoRenegotiationTheOutputHasNoRoomForWaitsForTheNextFlush
tls12-noreneg-after-flight	src/client/stream.c	  if (c->version != 0x0303u \|\| c->wr_epoch != GTLS_EPOCH_APPLICATION \|\|\n      c->out[GTLS_EPOCH_INITIAL].len != 0 \|\| c->out[GTLS_EPOCH_HANDSHAKE].len != 0) {	  if (0) {	testServer12	Server12After.ARenegotiationInTheFeedThatFinishesWaitsForTheServersFlight
tls12-noreneg-not-last	src/client/stream.c	if (c->local_closed \|\| c->sec.wr.seq + 1u >= c->sec.wr.limit) {	if (c->local_closed) {	testClient12	Records12.NoNoRenegotiationTakesTheKeysLastRecordNumber
tls12-key-end-full	src/client/stream.c	*full = 1;	c->local_closed = 1;	testClient12	Records12.ACloseNotifyTheOutputHasNoRoomForGoesOnTheNextWriteEvenOfNothing
tls12-close-on-empty-write	src/client/stream.c	if (c->version == 0x0303u \&\& len == 0 \&\& c->sec.wr.seq + 1u >= c->sec.wr.limit) {	if (0) {	testClient12	Records12.A*WriteOfNothing*
tls12-key-exhausted-write	src/client/stream.c	if (c->sec.wr.limit <= c->sec.wr.seq) {	if (0) {	testClient12	Records12.AKeyWithNoNumberLeftIsALimitAndAClosedEndNeverOkForEver
tls12-key-exhausted-close	src/client/stream.c	if (c->version == 0x0303u \&\& c->sec.wr.seq >= c->sec.wr.limit) {	if (0) {	testClient12	Records12.AKeyWithNoNumberLeftIsALimitAndAClosedEndNeverOkForEver
tls12-hello-request-ignored	src/client/client.c	if (type == GTLS_HS_HELLO_REQUEST \&\& c->state != GTLS_STATE_CONNECTED) {	if (0) {	testClient12	Records12.AHelloRequest*
tls12-hello-request-ignored-in-fin	src/client/client.c	if (type == GTLS_HS_HELLO_REQUEST \&\& c->state != GTLS_STATE_CONNECTED) {	if (type == GTLS_HS_HELLO_REQUEST \&\& c->state != GTLS_STATE_CONNECTED \&\& c->state != GTLS_STATE_WAIT_FIN12) {	testClient12	Records12.AHelloRequestInEveryHandshakeStateIsIgnored
tls12-hello-request-counted	src/client/client.c	return count_hello_request(c, \&c->hello_requests_ignored);	return GTLS_OK;	testClient12	Records12.*HelloRequest*Handshake*
tls12-sig-algs-cert	src/client/clientauth.c	    if (result == GTLS_OK \&\& c->context->sig_alg_cert_count != 0) {	    if (0) {	testClient12	SigAlgsCert.ThePathMustMapToAListedSchemeUnderEitherVersion
tls12-sig-algs-cert-curve-p384	src/client/verify.c	if ((issuer_key == GCERT_X509_P384 \|\| issuer_key == 0) \&\& cert->sig_hash == GSEC_RSA_SHA384) {	if (cert->sig_hash == GSEC_RSA_SHA384) {	testClient12	SigAlgsCert.AnEcdsaIssuerWhoseCurveAndHashDisagreeIsNoTls13SchemeAndIsATls12One
tls12-sig-algs-cert-curve-p256	src/client/verify.c	if ((issuer_key == GCERT_X509_P256 \|\| issuer_key == 0) \&\& cert->sig_hash == GSEC_RSA_SHA256) {	if (cert->sig_hash == GSEC_RSA_SHA256) {	testClient12	SigAlgsCert.AnEcdsaIssuerWhoseCurveAndHashDisagreeIsNoTls13SchemeAndIsATls12One
tls12-ccs-state	src/client/stream.c	if (c->state != (client ? GTLS_STATE_WAIT_CCS12 : GTLS_STATE_S_WAIT_CCS12) \|\|\n      c->in.len != 0 \|\| n != 1u \|\| body[0] != 1u) {	if (n != 1u \|\| body[0] != 1u) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Ccs*
tls12-record-version	src/client/stream.c	if (h[1] != 3u \|\| (c->version == 0x0303u \&\& h[2] != 3u)) {	if (h[1] != 3u) {	testClient12	Records12.AfterTheServerHelloEveryRecordSaysTls12
tls12-ccs-sent	src/client/stream.c	result = put_plain(c, GTLS_CT_CHANGE_CIPHER_SPEC, 0x0303, \&one, 1);\n    if (result != GTLS_OK) {\n      return result;\n    }\n    c->ccs_sent = 1;	result = GTLS_OK; (void)one;\n    if (result != GTLS_OK) {\n      return result;\n    }\n    c->ccs_sent = 1;	testClient12	Records12.TheClientsFlightIsPlainKeyExchangeThenChangeCipherSpecThenSealedFinished
tls12-user-canceled-level	src/client/stream.c	body[1] == GTLS_ALERT_USER_CANCELED \&\& c->version != 0x0303u) {	body[1] == GTLS_ALERT_USER_CANCELED) {	testClient12	Records12.AlertsUnderKeysFollowTheLevelRules
tls12-warning-level	src/client/stream.c	if (tls12_alert_levels(c) \&\& body[0] == GTLS_ALERT_WARNING \&\&	if (tls12_alert_levels(c) \&\&	testClient12	Records12.A*
tls12-warning-types	src/client/stream.c	tls12_warning_ignorable(body[1])) {	(tls12_warning_ignorable(body[1]) \|\| 1)) {	testClient12	Records12.A*
tls12-warning-unrecognized-name	src/client/stream.c	case GTLS_ALERT_UNRECOGNIZED_NAME:	/* planted */	testClient12	Records12.A*
tls12-warning-certificate	src/client/stream.c	case 45u: /* certificate_expired */	/* planted */	testClient12	Records12.AlertsUnderKeysFollowTheLevelRules
tls12-warning-before-hello	src/client/stream.c	(c->role == GTLS_ROLE_CLIENT \&\& c->version == 0u \&\& !c->retried \&\&\n          (c->context->versions \& GTLS_VERSION_TLS12) != 0);	0;	testClient12	Records12.AWarning*
tls12-warning-not-after-retry	src/client/stream.c	c->version == 0u \&\& !c->retried \&\&	c->version == 0u \&\&	testClient12	Records12.AWarning*
tls12-warning-cap	src/client/stream.c	if (++c->warnings > c->limits.max_warning_alerts) {	if (0) {	testClient12	Records12.A*
tls12-record-size-cap	src/client/stream.c	    if (len > cap) {	    if (0 \&\& len > cap) {	testClient12	Records12.ARecordPastItsSizeIsAnOverflowFromItsHeader
tls12-record-size-cap-plain	src/client/stream.c	size_t cap = c->rd_epoch == GTLS_EPOCH_INITIAL ? GTLS_RECORD_PLAIN_MAX	size_t cap = c->rd_epoch == GTLS_EPOCH_INITIAL ? GTLS_RECORD_CIPHERTEXT_MAX	testClient12	Records12.ARecordPastItsSizeIsAnOverflowFromItsHeader
server-version-reported	src/server/server.c	c->version = 0x0304u;	(void)0;	testStream	Version.*
tls12-write-limit-close	src/client/stream.c	if (c->version == 0x0303u \&\& c->sec.wr.seq + 1u >= c->sec.wr.limit) {	if (0) {	testClient12	Records12.AtTheKeyUsageLimitTheClientSendsCloseNotifyAndTheWriteIsALimit
tls12-seal-form	src/client/stream.c	    return gtls_record12_seal(\&c->sec.wr, type, data, n, \&c->wire);	    return gtls_record_seal(\&c->sec.wr, type, data, n, 0, \&c->wire);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
tls12-message-interface	src/client/client.c	  return (c->context->versions \& GTLS_VERSION_TLS12) != 0;\n}	  return (c->context->versions \& GTLS_VERSION_TLS12) != 0 \&\& 0;\n}	testClient	Context12.WithTls12TheMessageInterfaceIsRefusedAndTheStreamWorks
server-sig-algs-cert-mode-none	src/client/context.c	      if (config->trust != NULL \|\| config->sig_algs_cert != NULL \|\|\n          config->sig_alg_cert_count != 0 \|\| 	      if (config->trust != NULL \|\| 	testClient	Context12.AServerWithoutAClientAuthModeRefusesSignatureAlgorithmsCert
tls12-quic-refused	src/client/context.c	if ((config->versions \& GTLS_VERSION_TLS12) != 0 \&\& config->omit_end_of_early_data) {	if (0) {	testClient	Context12.QuicWithTls12IsRefused
tls12-ecdsa-sha512-gate	src/client/context.c	!(tls12_only \&\& v == GCERT_SIG_ECDSA_SHA512)	!((tls12_only \|\| 1) \&\& v == GCERT_SIG_ECDSA_SHA512)	testClient	Context12.EcdsaWithSha512NeedsATls12OnlyContextAndLegacyHashesAreNeverAccepted
tls12-ecdsa-sha512-dual	src/client/context.c	c->versions == GTLS_VERSION_TLS12,\n          default_sig_algs	(c->versions \& GTLS_VERSION_TLS12) != 0,\n          default_sig_algs	testClient	Context12.EcdsaWithSha512NeedsATls12OnlyContextAndLegacyHashesAreNeverAccepted
tls12-ecdsa-sha512-dual-cert	src/client/context.c	c->versions == GTLS_VERSION_TLS12, NULL	(c->versions \& GTLS_VERSION_TLS12) != 0, NULL	testClient	Context12.EcdsaWithSha512NeedsATls12OnlyContextAndLegacyHashesAreNeverAccepted
tls12-suites-without-tls12	src/client/context.c	if ((config->versions \& GTLS_VERSION_TLS12) == 0 \&\& config->tls12_suite_count != 0) {	if (0) {	testClient	Context12.*
tls12-suites-pair-schemes	src/client/context.c	    if (!pairs) {	    if (0 \&\& !pairs) {	testClient	Context12.ATls12OnlyContextNeedsASuiteAndASchemeThatPair
tls12-suites-pair-only-alone	src/client/context.c	if (c->versions == GTLS_VERSION_TLS12) {\n    /* With 1.2 alone	if (c->versions \& GTLS_VERSION_TLS12) {\n    /* With 1.2 alone	testClient	Context12.ATls12OnlyContextNeedsASuiteAndASchemeThatPair
tls12-suites-pair-each-suite	src/client/context.c	if (!gtls_tls12_key_fits_suite((uint32_t)c->tls12_suites[i], kinds[k])) {	if (!gtls_tls12_key_fits_suite((uint32_t)c->tls12_suites[0], kinds[k])) {	testClient	Context12.ATls12OnlyContextNeedsASuiteAndASchemeThatPair
tls12-handshake-scheme-rule	src/client/context.c	if ((versions \& GTLS_VERSION_TLS13) != 0 \&\& gtls_cv_scheme_ok(scheme)) {	if (gtls_cv_scheme_ok(scheme) \|\| 1) {	testClient	Context12.AHandshakeSchemeMustBeUsableUnderAnEnabledVersion
tls12-no-session-offer	src/session/session.c	  if (session->version == 0x0304u) {\n    if ((c->context->versions \& GTLS_VERSION_TLS13) == 0) {	  if (session->version == 0x0304u) {\n    if (0) {	testClient	Context12.AOneTwoOnlyConnectionTakesNoSession
server12-ems-required	src/server/server.c	  if (!o->t12.ems) {	  if (0) {	testServer12sim	Matrix12Server.TheClientHellosRequirementsAgainstTheScriptedClient
server12-renegotiation-signal	src/server/server.c	if (!o->t12.renegotiation \&\& !o->t12.renegotiation_scsv) {	if (0) {	testServer12sim	Matrix12Server.TheClientHellosRequirementsAgainstTheScriptedClient
server12-renegotiation-empty	src/server/server.c	if (o->t12.renegotiation \&\& o->t12.renegotiation_len != 0) {	if (0) {	testServer12	Server12Hello.WhatA12HelloMustCarry
server12-point-formats	src/server/server.c	if (o->t12.point_formats \&\& !o->t12.point_uncompressed) {	if (0) {	testServer12	Server12Hello.WhatA12HelloMustCarry
server12-compression	src/server/server.c	  if (!o->t12.null_compression) {	  if (0) {	testServer12	Server12Hello.WhatA12HelloMustCarry
server12-dual-13-compression	src/server/server.c	  if (ch->compression_len != 1u \|\| ch->compression[0] != 0) {\n    return gtls_conn_illegal(c);\n  }\n  /* A PSK offer	  if (0) {\n    return gtls_conn_illegal(c);\n  }\n  /* A PSK offer	testServer12	Server12Version.ADualServerHoldsATls13HelloToExactlyNullCompression
server12-legacy-version	src/server/server.c	tls12 = ch->legacy_version >= 0x0303u;	tls12 = 1;	testServer12	Server12Version.WhatCannotSettleIsProtocolVersion
server12-supported-versions-outrank	src/server/server.c	  } else {\n    tls12 = ch->legacy_version	  }\n  if (1) {\n    tls12 = ch->legacy_version	testServer12	Server12Version.SupportedVersionsOutranksLegacyVersion
server12-no-tls12-after-retry	src/server/server.c	if (*version == 0x0303u \&\& c->state == GTLS_STATE_S_WAIT_CH2) {	if (0) {	testServer12	Server12Version.ASecondHelloAfterARetryCannotSettleOnTls12
server12-sentinel	src/server/server.c	  if ((c->context->versions \& GTLS_VERSION_TLS13) != 0) {\n    memcpy(random	  if (0) {\n    memcpy(random	testServer12sim	Matrix12Server.Sentinel*
server12-sentinel-only-dual	src/server/server.c	  if ((c->context->versions \& GTLS_VERSION_TLS13) != 0) {\n    memcpy(random	  if (1) {\n    memcpy(random	testServer12sim	Matrix12Server.NoSentinelFromA12OnlyServer
server12-ske-signed-randoms	src/server/server.c	memcpy(content, c->client_random, GTLS_TLS12_RANDOM_LEN);\n  memcpy(content + GTLS_TLS12_RANDOM_LEN, c->server_random,	memcpy(content, c->server_random, GTLS_TLS12_RANDOM_LEN);\n  memcpy(content + GTLS_TLS12_RANDOM_LEN, c->client_random,	testServer12	Server12Flight.ThisLibrarysClientAcceptsTheFlight
server12-ecdsa-curve-p256	src/server/server.c	(id->key_kind == GCERT_X509_P256 \&\&\n          !has_u16(o->groups, o->group_count, GTLS_GROUP_SECP256R1)) \|\|	0 \|\|	testServer12	Server12Hello.WhatA12HelloMustCarry
server12-ecdsa-curve-p384	src/server/server.c	(id->key_kind == GCERT_X509_P384 \&\&\n          !has_u16(o->groups, o->group_count, GTLS_GROUP_SECP384R1))) {	0) {	testServer12	Server12Choice.AP384KeyNeedsP384AmongTheClientsGroups
server12-scheme-offered	src/server/server.c	if (has_u16(o->sigs, o->sig_count, s) \&\&\n        gcert_key_scheme_fits_tls12	if (1 \&\&\n        gcert_key_scheme_fits_tls12	testServer12sim	Matrix12Server.OnlyMd5AndSha1SchemesFindNothing
server12-scheme-fits	src/server/server.c	        gcert_key_scheme_fits_tls12((GCERT_SigScheme)s, id->key_kind) \&\& gtls_identity_key_can_sign(id, s)) {\n      return s;	        1 \&\& gtls_identity_key_can_sign(id, s)) {\n      return s;	testServer12	Server12Flight.EachKeyKindSignsItsSuitesKeyExchange
server12-key-fits-suite	src/server/server.c	  if (!gtls_tls12_key_fits_suite(suite, id->key_kind) \|\|	  if ((!gtls_tls12_key_fits_suite(suite, id->key_kind) \&\& 0) \|\|	testServer12	Server12Flight.EachKeyKindSignsItsSuitesKeyExchange
server12-suite-offered	src/server/server.c	      if (!offered_suite(o, suite)) {\n        continue;\n      }\n      for (i = 0; i < x->identity_count	      if (0) {\n        continue;\n      }\n      for (i = 0; i < x->identity_count	testServer12	Server12Flight.EverySuiteAndGroupTheClientNamesAlone
server12-group-offered	src/server/server.c	        has_u16(o->groups, o->group_count, (unsigned)x->groups[i])) {\n      c->group = x->groups[i];	        1) {\n      c->group = x->groups[i];	testServer12	Server12Flight.EverySuiteAndGroupTheClientNamesAlone
server12-identities-can-serve	src/client/context.c	if (c->role == GTLS_ROLE_SERVER \&\& c->versions == GTLS_VERSION_TLS12 \&\&\n        !identities_can_serve_tls12(c)) {	if (0) {	testClient	Context12.ATls12OnlyServerNeedsASuiteThatOneOfItsIdentitiesCanServe
server12-identities-key-fits	src/client/context.c	      if (!gtls_tls12_key_fits_suite((uint32_t)x->tls12_suites[i], kind)) {\n        continue;	      if (0) {\n        continue;	testClient	Context12.ATls12OnlyServerNeedsASuiteThatOneOfItsIdentitiesCanServe
server12-identities-scheme-fits	src/client/context.c	        if (gcert_key_scheme_fits_tls12(x->sig_algs[k], kind)) {\n          return 1;	        if (1) {\n          return 1;	testClient	Context12.ATls12OnlyServerNeedsASuiteThatOneOfItsIdentitiesCanServe
server-chain-listed-13	src/server/server.c	(pass == 0 \&\& !chain_listed(o, \&x->identities[i], 0))) {	(0)) {	testServer12	Server12Choice.SignatureAlgorithmsCertPrefersAChainTheClientCanCheck
server12-version-before-signing	src/server/server.c	  c->version = 0x0303u;\n  c->sni_acknowledged	  c->sni_acknowledged	testServer12	Server12Seam.TheSignerSignsTheKeyExchangeAsTls12ReadsIt
server12-chain-listed-preferred	src/server/server.c	(pass == 0 \&\& !chain_listed(o, id, 1))) {	(0)) {	testServer12	Server12Choice.SignatureAlgorithmsCertPrefersAChainTheClientCanCheck
server12-chain-listed-tls12	src/server/server.c	(pass == 0 \&\& !chain_listed(o, id, 1))) {	(pass == 0 \&\& !chain_listed(o, id, 0))) {	testServer12	Server12Choice.AChainIsMappedAsTheVersionReadsIt
server-chain-map-13	src/client/context.c	id->schemes13[n] = (uint16_t)gtls_cert_signature_scheme(\&cert, issuer_key, 0);	id->schemes13[n] = (uint16_t)gtls_cert_signature_scheme(\&cert, issuer_key, 1);	testServer12	Server12Choice.AChainIsMappedAsTheVersionReadsIt
server-chain-map-issuer	src/client/context.c	      issuer_key = issuer.key;	      (void)issuer;	testServer12	Server12Choice.AChainIsMappedAsTheVersionReadsIt
server-chain-top-only	src/client/context.c	if (i > 0 \&\& i + 1u == id->chain_count \&\& cert.issuer_len	if (i > 0 \&\& cert.issuer_len	testServer12	Server12Choice.OnlyTheTopOfAChainIsTakenForTheAnchor
server-chain-top-skipped	src/client/context.c	if (i > 0 \&\& i + 1u == id->chain_count \&\& cert.issuer_len	if (0 \&\& i + 1u == id->chain_count \&\& cert.issuer_len	testServer12	Server12Choice.OnlyTheTopOfAChainIsTakenForTheAnchor
server-chain-scheme-zero	src/server/server.c	if (schemes[i] == 0 \|\| !has_u16(list, count, schemes[i])) {	if (!has_u16(list, count, schemes[i])) {	testServer12	Server12Choice.ASignatureNoSchemeNamesIsListedByNothing
server12-sig-algs-cert-one-identity	src/server/server.c	if (e != NULL \&\& c->context->identity_count > 1u) {	if (e != NULL) {	testServer12	Server12Choice.WithOneIdentitySignatureAlgorithmsCertDecidesNothing
server12-sni-acknowledged	src/server/server.c	c->sni_acknowledged = c->client_sni_len != 0 \&\& (c->sni_matched \|\| c->seam_chain != NULL);\n  sp.ack_status_request	c->sni_acknowledged = 0;\n  sp.ack_status_request	testServer12	Server12Flight.AnRsaServerAnswersWithTheWholeFirstFlight
server12-cke-shared-secret	src/server/server.c	    return gtls_conn_illegal(c); /* not a point, or one of small order */	    result = GTLS_OK;	testServer12sim	Matrix12Server.ABadClientKeyExchangePointIsIllegal
server12-pms-wipe	src/server/server.c	  (void)gsec_wipe(c->sec.pms12, sizeof c->sec.pms12);\n  c->sec.pms12_len = 0;	  c->sec.pms12_len = 0;	testServer12	Server12ClientFlight.TheClientsFlightRecordByRecord
server12-session-hash	src/server/server.c	    result = gtls_tls12_master_secret_in(hash, c->sec.pms12, c->sec.pms12_len, c->scratch.th,	    result = gtls_tls12_master_secret_in(hash, c->sec.pms12, c->sec.pms12_len, c->server_random,	testServer12	Server12Loopback.EverySuiteGroupSchemeAndKeyKind
server12-read-key-half	src/server/server.c	result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 1, 0);	result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);	testServer12	Server12Loopback.EverySuiteGroupSchemeAndKeyKind
server12-write-key-limit	src/server/server.c	gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 0,\n        c->limits.max_records_per_key);	gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 0,\n        0);	testServer12	Server12After.TheKeyUsageLimitClosesTheServersSide
server12-client-finished-check	src/server/server.c	    result = gtls_tls12_finished_check(hash, c->sec.master12, 1, c->scratch.th, verify,\n        GTLS_TLS12_VERIFY_LEN, \&c->scratch.prf12);	    (void)verify;	testServer12sim	Matrix12Server.ABadClientFinishedIsRefused
server12-client-finished-label	src/server/server.c	gtls_tls12_finished_check(hash, c->sec.master12, 1, c->scratch.th, verify,	gtls_tls12_finished_check(hash, c->sec.master12, 0, c->scratch.th, verify,	testServer12	Server12Loopback.EverySuiteGroupSchemeAndKeyKind
server12-server-finished-label	src/server/server.c	result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 0, c->scratch.th,\n        c->scratch.verify, \&c->scratch.prf12);	result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 1, c->scratch.th,\n        c->scratch.verify, \&c->scratch.prf12);	testServer12	Server12Loopback.EverySuiteGroupSchemeAndKeyKind
server12-server-finished-transcript	src/server/server.c	  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  if (c->resumed) {	  result = GTLS_OK;\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  if (c->resumed) {	testServer12	Server12Loopback.EverySuiteGroupSchemeAndKeyKind
server12-master-wipe	src/server/server.c	  result = queue_finished12(c, hash);\n  (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);	  result = queue_finished12(c, hash);	testServer12	Server12ClientFlight.TheClientsFlightRecordByRecord
server12-renegotiation-cap	src/server/server.c	if (++c->renegotiations > c->limits.max_renegotiations) {\n    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);	if (0) {\n    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_UNEXPECTED_MESSAGE);	testServer12	Server12After.AClientHelloIsRefusedWithAWarningAndCountedUpToTheCap
server12-renegotiation-refused	src/server/server.c	  return gtls_stream_refuse_renegotiation(c);	  return GTLS_OK;	testServer12	Server12After.AClientHelloIsRefusedWithAWarningAndCountedUpToTheCap
server12-renegotiation-counted	src/server/server.c	if (++c->renegotiations > c->limits.max_renegotiations) {	if (c->renegotiations + 1u > c->limits.max_renegotiations) {	testServer12	Server12After.TheCountOfAttemptsIsReadableFromTheFirst
renegotiation-attempts-read	src/client/client.c	  return c == NULL ? 0u : (uint32_t)c->renegotiations;	  return c == NULL ? 0u : 0u;	testServer12	Server12After.TheCountOfAttemptsIsReadableFromTheFirst
tls12-renegotiation-counted	src/client/client.c	  result = count_hello_request(c, \&c->renegotiations);	  result = count_hello_request(c, \&c->hello_requests_ignored);	testClient12	Records12.OnlyHelloRequestsAfterTheHandshakeAreCountedAsAttempts
tls12-ignored-not-attempts	src/client/client.c	    return count_hello_request(c, \&c->hello_requests_ignored);	    return count_hello_request(c, \&c->renegotiations);	testClient12	Records12.OnlyHelloRequestsAfterTheHandshakeAreCountedAsAttempts
renegotiation-attempts-read-client	src/client/client.c	  return c == NULL ? 0u : (uint32_t)c->renegotiations;	  return c == NULL ? 0u : 0u;	testClient12	Records12.OnlyHelloRequestsAfterTheHandshakeAreCountedAsAttempts
server12-post-handshake-unexpected	src/server/server.c	  if (type != GTLS_HS_CLIENT_HELLO) {\n    return gtls_conn_unexpected(c);\n  }\n  if (++c->renegotiations	  if (type > 255u) {\n    return gtls_conn_unexpected(c);\n  }\n  if (++c->renegotiations	testServer12	Server12After.AnyOtherHandshakeMessageIsUnexpected
server12-cke-only	src/server/server.c	      if (type != GTLS_HS_CLIENT_KEY_EXCHANGE) {	      if (0) {	testServer12sim	Matrix12Server.ACertificateFromTheClientIsUnexpected
server12-finished-only	src/server/server.c	    case GTLS_STATE_S_WAIT_FIN12:\n      if (type != GTLS_HS_FINISHED) {	    case GTLS_STATE_S_WAIT_FIN12:\n      if (0) {	testServer12	Server12State.TheClientsFinishedAloneMayComeUnderItsKeys
server12-message-before-ccs	src/server/server.c	      /* The client's ChangeCipherSpec comes next, not a message. */\n      return gtls_conn_unexpected(c);	      /* The client's ChangeCipherSpec comes next, not a message. */\n      return GTLS_OK;	testServer12	Server12ClientFlight.AChangeCipherSpecOutOfPlaceIsUnexpected
server12-no-tickets	src/server/server.c	  if (c->version == 0x0303u) {\n    return GTLS_ERR_INVALID; /* 1.2 issues	  if (0) {\n    return GTLS_ERR_INVALID; /* 1.2 issues	testServer12	Server12Loopback.TheAccessorsReportTheTls12Choice
server12-ccs-state	src/client/stream.c	(client ? GTLS_STATE_WAIT_CCS12 : GTLS_STATE_S_WAIT_CCS12)	(client ? GTLS_STATE_WAIT_CCS12 : c->state)	testServer12sim	Matrix12Server.AnEarlyOrSecondChangeCipherSpecIsUnexpected
server12-alert-levels	src/client/stream.c	  return c->version == 0x0303u \|\|\n      (c->role	  return 0 \|\|\n      (c->role	testServer12	Server12ClientFlight.AWarningTheServerCanIgnoreIsIgnored
server12-ccs-record-end	src/client/client.c	c->state == GTLS_STATE_S_WAIT_CCS12 \|\|	0 \|\|	testServer12	Server12ClientFlight.AChangeCipherSpecOutOfPlaceIsUnexpected
session-sid-room	src/session/session.c	if (len - at < sid_len + 2u) {	if (0) {	testTicket	SessionBlob.EveryPrefixOfAGoodBlobWithAValidDigestIsRefused:SessionBlob.EachLengthAndEachFieldIsCheckedOnItsOwnUnderAValidDigest	valgrind
session13-no-ems	src/session/session.c	secret_len == gtls_hash_len(hash) \&\& p[AT_EMS] == 0 \&\&	secret_len == gtls_hash_len(hash) \&\&	testTicket	SessionBlob.AValidDigestOverAnImpossibleSessionIsStillRefused
session13-no-sid	src/session/session.c	        sid_len == 0 \&\& ticket_len != 0;	        ticket_len != 0;	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session12-suite	src/session/session.c	return gtls_tls12_suite_params(suite, NULL, NULL, NULL, NULL) \&\&	return 1 \&\&	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session12-master-len	src/session/session.c	secret_len == GTLS_TLS12_MASTER_LEN \&\& p[AT_EMS] == 1 \&\&	secret_len <= GTLS_TLS12_MASTER_LEN \&\& p[AT_EMS] == 1 \&\&	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session12-ems	src/session/session.c	p[AT_EMS] == 1 \&\&	1 \&\&	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session12-no-age-add	src/session/session.c	r32(p + AT_AGE_ADD) == 0 \&\& r32(p + AT_EARLY) == 0 \&\&	1 \&\&	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session12-sid-max	src/session/session.c	sid_len <= 32u \&\&	sid_len <= 33u \&\&	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session12-ticket-or-id	src/session/session.c	(ticket_len != 0) != (sid_len != 0)	(ticket_len != 0 \|\| sid_len != 0)	testTicket	SessionBlob12.EachTls12RuleIsCheckedOnItsOwnUnderAValidDigest
session-copy-tls12	src/session/session.c	  memcpy(s->master12, from->master12, sizeof s->master12);	  (void)0;	testTicket	SessionBlob12.ATicketSessionAndAnIdSessionComeBackWithEveryField
ticket12-binds-13	src/session/ticket.c	    if (want != 0x0304u \|\|	    if (0 \|\|	testTicket	Ticket12.EverySuitesStateComesBackExactlyAndOnlyAsTls12
ticket12-binds-12	src/session/ticket.c	if (want != 0x0303u \|\| plain[at]	if (plain[at]	testTicket	Ticket12.EverySuitesStateComesBackExactlyAndOnlyAsTls12
ticket12-protocol-version	src/session/ticket.c	plain[at] != 0x03u \|\| plain[at + 1u] != 0x03u) {	0) {	testTicket	Ticket12.AnAuthentic12StateTheSealerWouldNotHaveWrittenIsRefusedAtEveryLength
ticket12-suite-read	src/session/ticket.c	    if (!gtls_tls12_suite_params(t->suite, NULL, NULL, NULL, NULL)) {	    if (0) {	testTicket	Ticket12.AnAuthentic12StateTheSealerWouldNotHaveWrittenIsRefusedAtEveryLength
ticket12-ems-read	src/session/ticket.c	    if (t->ems > 1) {	    if (0) {	testTicket	Ticket12.AnAuthentic12StateTheSealerWouldNotHaveWrittenIsRefusedAtEveryLength
ticket12-seal-suite	src/session/ticket.c	    if (!gtls_tls12_suite_params(p->suite, NULL, NULL, NULL, NULL) \|\|	    if (0 \|\|	testTicket	Ticket12.SealingRefusesA12StateItCannotEncode
ticket12-seal-ems	src/session/ticket.c	(p->ems != 0 \&\& p->ems != 1)	0	testTicket	Ticket12.SealingRefusesA12StateItCannotEncode
ticket12-seal-version	src/session/ticket.c	  } else if (p->version != 0x0304u \|\| gtls_suite_hash	  } else if (gtls_suite_hash	testTicket	Ticket12.SealingRefusesA12StateItCannotEncode
session-blob-bound-id	src/session/session.c	(l.max_ticket_bytes > 32u ? (size_t)l.max_ticket_bytes : 32u)	(size_t)l.max_ticket_bytes	testTicket
nst12-ticket-limit	src/msg/msg.c	  if (v.len > limits->max_ticket_bytes) {\n    return GTLS_ERR_LIMIT;\n  }\n  out->lifetime_hint	  if (limits == NULL) {\n    return GTLS_ERR_LIMIT;\n  }\n  out->lifetime_hint	testMsg	NewSessionTicket12.*
nst12-trailing	src/msg/msg.c	    result = gtls_reader_vector(\&r, 2, 0, 0, \&v);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_reader_end(\&r);\n  }	    result = gtls_reader_vector(\&r, 2, 0, 0, \&v);\n  }	testMsg	NewSessionTicket12.*
sh-session-ticket-flag	src/msg/msg.c	        s.flags \|= GTLS_SH_FLAG_SESSION_TICKET;	        s.flags \|= GTLS_SH_FLAG_UNKNOWN;	testMsg	ServerHello12*
ch12-session-ticket-read	src/msg/msg.c	    t.session_ticket = 1;\n    t.ticket = e->data;	    t.ticket = e->data;	testMsg	ClientHelloFor12.*
sh12-ack-session-ticket	src/msg/msg.c	  if (p->ack_session_ticket) {	  if (0) {	testMsg	ServerHello12Builder.*
hello-ticket-beside-psk	src/msg/msg.c	(p->ticket_len != 0 \&\& (!p->session_ticket \|\| p->psk != NULL))	(p->ticket_len != 0 \&\& !p->session_ticket)	testMsg	ClientHello12.*
hello-ticket-needs-12	src/msg/msg.c	      (p->session_ticket \&\& !v12) \|\| 	      	testMsg	ClientHello12.*
hello-ticket-written	src/msg/msg.c	    (void)gtls_buf_append(b, ticket, ticket_len);	    (void)ticket; (void)ticket_len;	testMsg	ClientHello12.*
hello-session-id-bound	src/msg/msg.c	p->sig_alg_count == 0 \|\| p->session_id_len > 32u \|\|	p->sig_alg_count == 0 \|\| p->session_id_len > 33u \|\|	testMsg	ClientHello.SessionIdIsUpToThirtyTwoBytesAndEchoed
offer13-version	src/client/client.c	return c->offer != NULL \&\& c->offer->version == 0x0304u ? c->offer : NULL;	return c->offer != NULL ? c->offer : NULL;	testResume12	Resume12.*
offer12-version	src/client/client.c	return c->offer != NULL \&\& c->offer->version == 0x0303u ? c->offer : NULL;	return c->offer != NULL ? c->offer : NULL;	testResume
ticket-fresh-id	src/client/client.c	(o12 != NULL \&\& o12->ticket_len != 0))) {	0)) {	testResume12	Resume12.*
ticket-in-hello	src/client/client.c	    p.ticket = o12->ticket;\n    p.ticket_len = o12->ticket_len;	    (void)0;	testResume12	Resume12.*
id-in-hello	src/client/client.c	    memcpy(p.session_id, o12->sid, o12->sid_len);\n    p.session_id_len = o12->sid_len;	    (void)0;	testResume12	Resume12.ASessionIdResumesWithItsIdAndAnEmptySessionTicket
hello-asks-for-ticket	src/client/client.c	p.session_ticket = (c->context->versions \& GTLS_VERSION_TLS12) != 0;	p.session_ticket = 0;	testResume12	Sessions12.*
hello-13-no-ticket-ext	src/client/client.c	p.session_ticket = (c->context->versions \& GTLS_VERSION_TLS12) != 0;	p.session_ticket = 1;	testClient
resume12-suite	src/client/client.c	if (suite != o->suite \|\| (sh->flags \& GTLS_SH_FLAG_SERVER_NAME) != 0) {	if ((sh->flags \& GTLS_SH_FLAG_SERVER_NAME) != 0) {	testResume12	Matrix/AbbreviatedFailures.FailWithTheirOwnResultAndAlert/AnotherSuite
resume12-no-sni-ack	src/client/client.c	if (suite != o->suite \|\| (sh->flags \& GTLS_SH_FLAG_SERVER_NAME) != 0) {	if (suite != o->suite) {	testResume12	Matrix/AbbreviatedFailures.FailWithTheirOwnResultAndAlert/ServerNameAcknowledged
resume12-session-master	src/client/client.c	  memcpy(c->sec.master12, o->master12, sizeof c->sec.master12);\n		testResume12	Resume12.*
resume12-echo-needs-offer	src/client/client.c	    if (offer12(c) == NULL) {\n      return gtls_conn_illegal(c);	    if (0) {\n      return gtls_conn_illegal(c);	testResume12	AbbreviatedFailures.OurOwnIdBackWithNoSessionOnOfferIsStillRefused
tls12-ticket-ack-empty	src/client/client.c	(sh->flags \& GTLS_SH_FLAG_SESSION_TICKET) != 0 \&\& sh->session_ticket_len != 0) {	0) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/SessionTicketWithABody
resume12-nst-state	src/client/client.c	      : c->ticket12_acked ? GTLS_STATE_WAIT_NST12 : GTLS_STATE_WAIT_CCS12;	      : GTLS_STATE_WAIT_CCS12;	testResume12	Resume12.AResumingServerMayRenewWithANewTicket
full12-nst-state	src/client/client.c	c->state = c->ticket12_acked ? GTLS_STATE_WAIT_NST12 : GTLS_STATE_WAIT_CCS12;	c->state = GTLS_STATE_WAIT_CCS12;	testResume12	Sessions12.ANewSessionTicketMakesASessionOfTheTicketWithTheConnectionsSecret
nst12-hint-zero	src/client/client.c	lifetime = t.lifetime_hint == 0 ? GTLS_SESSION12_ID_LIFETIME	lifetime = 0 ? GTLS_SESSION12_ID_LIFETIME	testResume12	Sessions12.AHintOfZeroIsADayAndNoHintIsTakenPastSevenDays
nst12-hint-cap	src/client/client.c	: t.lifetime_hint < GTLS_TICKET_LIFETIME_MAX ? t.lifetime_hint : GTLS_TICKET_LIFETIME_MAX;	: t.lifetime_hint;	testResume12	Sessions12.AHintOfZeroIsADayAndNoHintIsTakenPastSevenDays
nst12-empty-ticket	src/client/client.c	  if (t.ticket_len != 0 \&\& session_sealable(c)) {\n    lifetime =	  if (session_sealable(c)) {\n    lifetime =	testResume12	Resume12.AnEmptyRenewalLeavesNoNewSession
nst12-in-transcript	src/client/client.c	  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  if (t.ticket_len != 0 \&\& session_sealable(c)) {	  if (t.ticket_len != 0 \&\& session_sealable(c)) {	testResume12	Sessions12.ANewSessionTicketMakesASessionOfTheTicketWithTheConnectionsSecret
nst12-type	src/client/client.c	    case GTLS_STATE_WAIT_NST12:\n      if (type != GTLS_HS_NEW_SESSION_TICKET) {	    case GTLS_STATE_WAIT_NST12:\n      if (0) {	testNegative12	StateTable12.EveryMessageTypeInEveryWaitingState
resume12-client-finished	src/client/client.c	  if (c->resumed) {\n    result = queue_finished12(c, hash);	  if (0) {\n    result = queue_finished12(c, hash);	testResume12	Resume12.*
resume12-client-finished-sender	src/client/client.c	    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 1, c->scratch.th,\n        c->scratch.verify, \&c->scratch.prf12);\n  }\n  if (result == GTLS_OK) {\n    c->scratch.fin[0] = GTLS_HS_FINISHED;\n    c->scratch.fin[1] = 0;\n    c->scratch.fin[2] = 0;\n    c->scratch.fin[3] = GTLS_TLS12_VERIFY_LEN;\n    memcpy(c->scratch.fin + 4, c->scratch.verify, GTLS_TLS12_VERIFY_LEN);\n    result = gtls_transcript_update(\&c->sec.transcript, c->scratch.fin,\n        4u + GTLS_TLS12_VERIFY_LEN);\n  }\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  return gtls_conn_queue(	    result = gtls_tls12_finished_verify_data(hash, c->sec.master12, 0, c->scratch.th,\n        c->scratch.verify, \&c->scratch.prf12);\n  }\n  if (result == GTLS_OK) {\n    c->scratch.fin[0] = GTLS_HS_FINISHED;\n    c->scratch.fin[1] = 0;\n    c->scratch.fin[2] = 0;\n    c->scratch.fin[3] = GTLS_TLS12_VERIFY_LEN;\n    memcpy(c->scratch.fin + 4, c->scratch.verify, GTLS_TLS12_VERIFY_LEN);\n    result = gtls_transcript_update(\&c->sec.transcript, c->scratch.fin,\n        4u + GTLS_TLS12_VERIFY_LEN);\n  }\n  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  return gtls_conn_queue(	testResume12	Resume12.*
session12-id-not-on-resume	src/client/client.c	} else if (!c->resumed \&\& c->sid12_len != 0 \&\& session_sealable(c)) {	} else if (c->sid12_len != 0 \&\& session_sealable(c)) {	testResume12	Resume12.ASessionIdResumesWithItsIdAndAnEmptySessionTicket
session12-id-needs-id	src/client/client.c	} else if (!c->resumed \&\& c->sid12_len != 0 \&\& session_sealable(c)) {	} else if (!c->resumed \&\& session_sealable(c)) {	testResume12	Sessions12.AServerThatGivesNeitherAnIdNorATicketGivesNoSession
session12-ticket-kept	src/client/client.c	    c->pending12 = NULL;\n    result = keep_session(c, s);	    c->pending12 = NULL;\n    gtls_session_free(s);	testResume12	Sessions12.*
session12-ticket-no-id	src/client/client.c	  if (ticket_len != 0) {\n    memcpy(s->ticket, ticket, ticket_len);\n  } else {	  if (ticket_len != 0) {\n    memcpy(s->ticket, ticket, ticket_len);\n  }\n  {	testResume12	Sessions12.ANewSessionTicketMakesASessionOfTheTicketWithTheConnectionsSecret
tls12-trailing-after-shd	src/client/client.c	        (before == GTLS_STATE_WAIT_SHD \&\& !was_cr) \|\|	        (was_cr \&\& 0) \|\|	testResume12	FullHandshakeTickets.ATicketInTheFirstFlightIsUnexpected
tls12-ticket-ack-not-offered	src/client/client.c	((sh->flags \& GTLS_SH_FLAG_SESSION_TICKET) != 0 \&\& !offered_ext(c, GTLS_EXT_SESSION_TICKET)) \|\|	0 \|\|	testNegative12	Failures12.ASessionTicketAcknowledgementToAHelloWithoutTheExtensionIsUnsupported
server-resume12-open-version	src/server/server.c	now, 0x0303u, o->t12.ticket,	now, 0x0304u, o->t12.ticket,	testServerresume12	ServerResume12.*:Fallbacks12.TheControl*
server-resume12-ticket-count	src/server/server.c	      x->ticket_count == 0) {\n    return 0;	      0) {\n    return 0;	testServerresume12	Matrix/Fallbacks12.*/TicketCountZero
server-resume12-age-edge	src/server/server.c	(uint64_t)now - (uint64_t)t->issued < t->lifetime \&\&\n      within_server_lifetime	(uint64_t)now - (uint64_t)t->issued <= t->lifetime \&\&\n      within_server_lifetime	testServerresume12	Matrix/Fallbacks12.*/Expired
server-resume12-server-lifetime	src/server/server.c	      within_server_lifetime(t, x, now) \&\&\n      offered_suite(o, t->suite) \&\& context_suite12	      offered_suite(o, t->suite) \&\& context_suite12	testServerresume12	Matrix/Fallbacks12.*/OlderThanThisServersLifetime
server-resume12-ticket-lifetime	src/server/server.c	(uint64_t)now - (uint64_t)t->issued < t->lifetime \&\&\n      within_server_lifetime	1 \&\&\n      within_server_lifetime	testServerresume12	Matrix/Fallbacks12.*/Expired
server-resume12-offered-suite	src/server/server.c	offered_suite(o, t->suite) \&\& context_suite12(x, t->suite) \&\&	context_suite12(x, t->suite) \&\&	testServerresume12	Matrix/Fallbacks12.*/SuiteNotOffered
server-resume12-enabled-suite	src/server/server.c	offered_suite(o, t->suite) \&\& context_suite12(x, t->suite) \&\&	offered_suite(o, t->suite) \&\&	testServerresume12	Matrix/Fallbacks12.*/SuiteNoLongerEnabled
server-resume12-server-name	src/server/server.c	ticket_names_match(t, o) \&\& t->alpn_len == c->alpn_selected_len	t->alpn_len == c->alpn_selected_len	testServerresume12	Matrix/Fallbacks12.*/AnotherServerName:Matrix/Fallbacks12.*/NoServerNameNow
server-resume12-alpn-length	src/server/server.c	ticket_names_match(t, o) \&\& t->alpn_len == c->alpn_selected_len \&\&	ticket_names_match(t, o) \&\&	testServerresume12	Matrix/Fallbacks12.*/AnAlpnProtocolTheTicketHadNone
server-resume12-alpn-bytes	src/server/server.c	(t->alpn_len == 0 \|\| gsec_equal(t->alpn, c->alpn_selected, t->alpn_len) == GSEC_OK) \&\&	1 \&\&	testServerresume12	Matrix/Fallbacks12.*/AnotherAlpnProtocolOfTheSameLength
server-resume12-alpn-first	src/server/server.c	  resume = select_alpn(c, o) ? try_resume12(c, o, now) : 0;	  resume = try_resume12(c, o, now);	testServerresume12	Fallbacks12.AnAlpnProtocolAsTheTicketsResumes
server-resume12-identity-by-name	src/server/server.c	  } else if (resume) {\n    choose_identity_by_name(c, o);	  } else if (resume) {\n    c->identity_index = 1;	testServerresume12	ServerResume12.AGoodTicket*
abbrev12-echo-id	src/server/server.c	  c->sni_acknowledged = 0;\n  sp.session_id = o->ch.session_id;\n  sp.session_id_len = o->ch.session_id_len;	  c->sni_acknowledged = 0;\n  sp.session_id = o->ch.session_id;\n  sp.session_id_len = 0;	testServerresume12	ServerResume12.AGoodTicket*
abbrev12-resumed	src/server/server.c	  c->version = 0x0303u;\n  c->resumed = 1;	  c->version = 0x0303u;\n  c->resumed = 0;	testServerresume12	ServerResume12.*
abbrev12-no-sni-ack	src/server/server.c	  c->resumed = 1;\n  c->sni_acknowledged = 0;	  c->resumed = 1;\n  c->sni_acknowledged = c->client_sni_len != 0;	testServerresume12	ServerResume12.AGoodTicket*
abbrev12-master	src/server/server.c	  memcpy(c->sec.master12, t->master, sizeof c->sec.master12);\n  result = install_keys12(c, suite);	  result = install_keys12(c, suite);	testServerresume12	ServerResume12.*
abbrev12-state	src/server/server.c	    return result;\n  }\n  c->state = GTLS_STATE_S_WAIT_CCS12;\n  return GTLS_OK;\n}\n\n/**\n * A ClientHello that settled	    return result;\n  }\n  c->state = GTLS_STATE_S_WAIT_FIN12;\n  return GTLS_OK;\n}\n\n/**\n * A ClientHello that settled	testServerresume12	ServerResume12.*
abbrev12-done-wipes	src/server/server.c	  if (c->resumed) {\n    (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);\n    if (c->peer_from_ticket) {	  if (c->resumed) {\n    if (c->peer_from_ticket) {	testServerresume12	ServerResume12.AGoodTicket*
wipe12-client-resume-keys	src/client/client.c	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  if (result != GTLS_OK) {	  (void)0; /* planted */\n  if (result != GTLS_OK) {	testResume12	Resume12.ATicketResumesInAnAbbreviatedHandshakeForEverySuite
wipe12-client-flight-keys	src/client/client.c	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);	  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
wipe12-client-flight-fin	src/client/client.c	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
wipe12-client-flight-verify	src/client/client.c	  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
wipe12-client-flight-th	src/client/client.c	  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n}\n\nstatic GTLS_Result on_server_hello_done(	  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)0; /* planted */\n}\n\nstatic GTLS_Result on_server_hello_done(	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
wipe12-client-finished-th	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);	  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
wipe12-client-finished-fin	src/client/client.c	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	testResume12	Resume12.ATicketResumesInAnAbbreviatedHandshakeForEverySuite
wipe12-client-finished-verify	src/client/client.c	  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  return result;	  (void)0; /* planted */\n  return result;	testResume12	Resume12.ATicketResumesInAnAbbreviatedHandshakeForEverySuite
wipe12-server-flight-sig	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.sig, sizeof c->scratch.flight.sig);\n  return result;	  (void)0; /* planted */\n  return result;	testServer12	Server12Flight.AnRsaServerAnswersWithTheWholeFirstFlight
wipe12-server-resume-opened	src/server/server.c	  (void)gsec_wipe(\&c->scratch.opened, sizeof c->scratch.opened);\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);	  (void)0; /* planted */\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);	testServerresume12	ServerResume12.AGoodTicketGivesTheAbbreviatedFlightAndNoCertificate
wipe12-server-resume-keys	src/server/server.c	  (void)gsec_wipe(\&c->scratch.opened, sizeof c->scratch.opened);\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	  (void)gsec_wipe(\&c->scratch.opened, sizeof c->scratch.opened);\n  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	testServerresume12	ServerResume12.AGoodTicketGivesTheAbbreviatedFlightAndNoCertificate
wipe12-server-resume-th	src/server/server.c	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	testServerresume12	ServerResume12.AGoodTicketGivesTheAbbreviatedFlightAndNoCertificate
wipe12-server-resume-verify	src/server/server.c	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);	testServerresume12	ServerResume12.AGoodTicketGivesTheAbbreviatedFlightAndNoCertificate
wipe12-server-resume-fin	src/server/server.c	  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n  if (resume) {	  (void)0; /* planted */\n  if (resume) {	testServerresume12	ServerResume12.AGoodTicketGivesTheAbbreviatedFlightAndNoCertificate
wipe12-server-cke-keys	src/server/server.c	  /* The one place the temporaries of the handler are wiped, on every path out. */\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	  /* The one place the temporaries of the handler are wiped, on every path out. */\n  (void)0; /* planted */\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	testServer12	Server12Version.BothEndsReportTheirExtendedMasterSecretOnceConnected
wipe12-server-cke-session-hash	src/server/server.c	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  return result;	  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);\n  (void)0; /* planted */\n  return result;	testServer12	Server12Loopback.DataInPiecesAndRecordsOfEverySize
wipe12-server-issue-state	src/server/server.c	  (void)gsec_wipe(p, sizeof *p);\n  drop_wire(c, wire, wire_len);	  (void)0; /* planted */\n  drop_wire(c, wire, wire_len);	testServerresume12	ServerIssue12.OneTicketBeforeTheChangeCipherSpecWhateverTheCount
wipe12-server-issue-ticket	src/server/server.c	    gcu_allocator_free(c->allocator, wire);\n  }\n  (void)gsec_wipe(c->scratch.ticket_wire, sizeof c->scratch.ticket_wire);	    gcu_allocator_free(c->allocator, wire);\n  }	testServerresume12	ServerIssue12.OneTicketBeforeTheChangeCipherSpecWhateverTheCount
wipe12-server-issue-iv	src/server/server.c	  (void)gsec_wipe(c->scratch.iv, sizeof c->scratch.iv);\n  if (result != GTLS_OK) {	  (void)0; /* planted */\n  if (result != GTLS_OK) {	testServerresume12	ServerIssue12.OneTicketBeforeTheChangeCipherSpecWhateverTheCount
wipe12-server-finished-th	src/server/server.c	static void client_finished12_wipe(GTLS_Conn * c) {\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);	static void client_finished12_wipe(GTLS_Conn * c) {\n  (void)0; /* planted */	testServer12	Server12Version.BothEndsReportTheirExtendedMasterSecretOnceConnected
wipe12-server-finished-verify	src/server/server.c	static void client_finished12_wipe(GTLS_Conn * c) {\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)gsec_wipe(c->scratch.verify, sizeof c->scratch.verify);	static void client_finished12_wipe(GTLS_Conn * c) {\n  (void)gsec_wipe(c->scratch.th, sizeof c->scratch.th);\n  (void)0; /* planted */	testServer12	Server12Version.BothEndsReportTheirExtendedMasterSecretOnceConnected
wipe12-server-finished-fin	src/server/server.c	  (void)gsec_wipe(c->scratch.fin, sizeof c->scratch.fin);\n}\n\nstatic GTLS_Result on_client_finished12(	  (void)0; /* planted */\n}\n\nstatic GTLS_Result on_client_finished12(	testServer12	Server12Version.BothEndsReportTheirExtendedMasterSecretOnceConnected
conn-free-wipe	src/client/client.c	  (void)gsec_wipe(c, sizeof *c);\n  gcu_allocator_free(allocator, c);	  (void)0; /* planted */\n  gcu_allocator_free(allocator, c);	testWipe	WipeTls12.*:WipeStream.*
selftest-early-kat	src/core/selftest.c	  result = gtls_schedule_early(&schedule, GTLS_HASH_SHA256);	  result = gtls_schedule_early(&schedule, GTLS_HASH_SHA384);	testSelftest	Selftest.PassesOnThisBuild
selftest-derived-kat	src/core/selftest.c	        schedule.hlen, "derived", empty, derived);	        schedule.hlen, "derivee", empty, derived);	testSelftest	Selftest.PassesOnThisBuild
selftest-master12-kat	src/core/selftest.c	      sizeof gtls_kat12_pms, gtls_kat12_session_hash, master);	      sizeof gtls_kat12_pms - 1u, gtls_kat12_session_hash, master);	testSelftest	Selftest.PassesOnThisBuild
selftest-keyblock12-kat	src/core/selftest.c	        gtls_kat12_client_random, gtls_kat12_server_random, block,	        gtls_kat12_server_random, gtls_kat12_client_random, block,	testSelftest	Selftest.PassesOnThisBuild
abbrev12-no-ticket-after	src/server/server.c	  if (c->resumed) {\n    (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);\n    if (c->peer_from_ticket) {	  if (0) {\n    (void)gsec_wipe(c->sec.master12, sizeof c->sec.master12);\n    if (c->peer_from_ticket) {	testServerresume12	ServerResume12.*
issue12-ack-asked	src/server/server.c	c->ticket12_acked = o->t12.session_ticket \&\& x->ticket_count != 0 \&\&	c->ticket12_acked = x->ticket_count != 0 \&\&	testServerresume12	ServerIssue12.TheAcknowledgement*
issue12-ack-count	src/server/server.c	c->ticket12_acked = o->t12.session_ticket \&\& x->ticket_count != 0 \&\&	c->ticket12_acked = o->t12.session_ticket \&\&	testServerresume12	ServerIssue12.TheAcknowledgement*
issue12-ack-key-now	src/server/server.c	      gtls_ticket_sealing_key(x->ticket_keys, x->ticket_key_count, now) != NULL;\n  result = choose12(c, o);	      x->ticket_key_count != 0;\n  result = choose12(c, o);	testServerresume12	ServerIssue12.TheAcknowledgement*
issue12-ack-sent	src/server/server.c	  sp.ack_session_ticket = c->ticket12_acked;	  sp.ack_session_ticket = 0;	testServerresume12	ServerIssue12.*
issue12-sends	src/server/server.c	  if (c->ticket12_acked) {\n    result = send_ticket12(c, now);	  if (0) {\n    result = send_ticket12(c, now);	testServerresume12	ServerIssue12.One*
issue12-version	src/server/server.c	    p->version = 0x0303u;\n    p->suite = (uint32_t)c->suite12;	    p->version = 0x0304u;\n    p->suite = (uint32_t)c->suite12;	testServerresume12	ServerIssue12.One*
issue12-master	src/server/server.c	    memcpy(p->master, c->sec.master12, sizeof p->master);\n		testServerresume12	ServerIssue12.One*:ServerResume12Loopback.EverySuite*
issue12-lifetime	src/server/server.c	    p->issued = now;\n    p->lifetime = x->ticket_lifetime;\n    memcpy(p->alpn, c->alpn_selected, c->alpn_selected_len);\n    p->alpn_len = c->alpn_selected_len;\n    if (c->client_sni_len != 0) {\n      memcpy(p->sni, c->client_sni, c->client_sni_len);\n    }\n    p->sni_len = c->client_sni_len;\n    result = seal_ticket(c, now, \&ticket_len, \&wire, \&wire_len);	    p->issued = now;\n    p->lifetime = 7;\n    memcpy(p->alpn, c->alpn_selected, c->alpn_selected_len);\n    p->alpn_len = c->alpn_selected_len;\n    if (c->client_sni_len != 0) {\n      memcpy(p->sni, c->client_sni, c->client_sni_len);\n    }\n    p->sni_len = c->client_sni_len;\n    result = seal_ticket(c, now, \&ticket_len, \&wire, \&wire_len);	testServerresume12	ServerIssue12.One*
issue12-hint	src/server/server.c	result = gtls_msg_build_new_session_ticket12(x->ticket_lifetime, wire,	result = gtls_msg_build_new_session_ticket12(0, wire,	testServerresume12	ServerIssue12.One*
issue12-limit-empty	src/server/server.c	    if (result == GTLS_ERR_LIMIT) {\n      result = GTLS_OK; /* sent empty */\n      ticket_len = 0;\n      c->ticket_withheld = 1;\n    }		testServerresume12	ServerIssue12.ATicketOverTheLimitIsSentEmpty
issue12-no-key-empty	src/server/server.c	  } else if (gtls_ticket_sealing_key(x->ticket_keys, x->ticket_key_count, now) != NULL) {\n    p->version = 0x0303u;	  } else if (1) {\n    p->version = 0x0303u;	testServerresume12	ServerIssue12.AKeyThatRanOutAfterTheHelloSendsAnEmptyTicket
issue12-plain-epoch	src/server/server.c	      result = emit(c, GTLS_EPOCH_INITIAL, \&m);\n    }\n    gtls_buf_free(\&m);\n  }\n  (void)gsec_wipe(p, sizeof *p);	      result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, m.data, m.len);\n    }\n    gtls_buf_free(\&m);\n  }\n  (void)gsec_wipe(p, sizeof *p);	testServerresume12	ServerIssue12.One*:ServerResume12Loopback.EverySuite*
resume-ticket-count	src/server/server.c	x->ticket_key_count == 0 \|\| x->ticket_count == 0) {\n    return GTLS_OK; /* psk_ke	x->ticket_key_count == 0 \|\| 0) {\n    return GTLS_OK; /* psk_ke	testResume	Resume.AServerWithATicketCountOfZeroAcceptsNoTicket
resume-server-lifetime	src/server/server.c	        within_server_lifetime(t, x, now) \&\&\n        ticket_names_match(t, o) \&\&	        ticket_names_match(t, o) \&\&	testResume	Resume.ATicketAsOldAsTheServersLifetimeNowIsAFullHandshake
server-lifetime-edge	src/server/server.c	(uint64_t)now - (uint64_t)t->issued < x->ticket_lifetime;	(uint64_t)now - (uint64_t)t->issued <= x->ticket_lifetime;	testResume	Resume.ATicketAsOldAsTheServersLifetimeNowIsAFullHandshake
server-resume12-ems	src/server/server.c	  if (t->ems != 1) {\n    return 0; /* RFC 7627	  if (0) {\n    return 0; /* RFC 7627	testServerresume12	Matrix/Fallbacks12.*/ASessionWithoutExtendedMasterSecret
server12-alpn-quiet	src/server/server.c	  resume = select_alpn(c, o) ? try_resume12(c, o, now) : 0;	  resume = choose_alpn(c, o) == GTLS_OK ? try_resume12(c, o, now) : 0;	testServerresume12	Fallbacks12.AHelloThatDoesNotResume*
session-version-before-length	src/session/session.c	if (len >= 1u \&\& p[0] != SESSION_VERSION) {	if (len >= 1u \&\& len < 4096u \&\& p[0] != SESSION_VERSION) {	testServerresume12	ServerResume12Loopback.ASessionThroughItsBlob*
retry-drops-session	src/client/client.c	    } else {\n      gtls_session_free(c->offer);\n      c->offer = NULL;\n    }	    } else {\n    }	testServerresume12	ServerResume12Loopback.ARetryDropsATls12Session*
ticket12-kept-before-finished	src/client/client.c	    c->pending12 = session12(c, t.ticket, t.ticket_len, lifetime, now);\n    if (c->pending12 == NULL) {\n      return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);\n    }	    result = keep_session(c, session12(c, t.ticket, t.ticket_len, lifetime, now));	testResume12	FullHandshakeTickets.*
tls12-h2-suite-default	src/client/context.c	  GTLS_TLS12_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n  GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,	  GTLS_TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,\n  GTLS_TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,	testClient	Context12.Http2NeedsAndHasC02fAndP256AmongTheDefaults
tls12-h2-group-default	src/client/context.c	GTLS_GROUP_X25519, GTLS_GROUP_SECP256R1, GTLS_GROUP_SECP384R1\n};	GTLS_GROUP_X25519, GTLS_GROUP_SECP384R1, GTLS_GROUP_SECP384R1\n};	testClient	Context12.Http2NeedsAndHasC02fAndP256AmongTheDefaults
tls12-hello-ems	src/msg/msg.c	  ext_begin(b, GTLS_EXT_EXTENDED_MASTER_SECRET, \&at);\n  gtls_buf_end(b, at, 2);\n	  (void)0;\n	testClient12	Handshake12.TheClientHelloOffersExtendedMasterSecretAndAnEmptyRenegotiationInfo
tls12-hello-renegotiation-info	src/msg/msg.c	  ext_begin(b, GTLS_EXT_RENEGOTIATION_INFO, \&at);\n  gtls_buf_u8(b, 0);\n  gtls_buf_end(b, at, 2);\n	  (void)0;\n	testClient12	Handshake12.TheClientHelloOffersExtendedMasterSecretAndAnEmptyRenegotiationInfo
server12-hello-ems	src/msg/msg.c	  ext_begin(out, GTLS_EXT_EXTENDED_MASTER_SECRET, \&at);\n  gtls_buf_end(out, at, 2);\n	  (void)0;\n	testServer12	Server12Flight.AnRsaServerAnswersWithTheWholeFirstFlight
server12-hello-renegotiation-info	src/msg/msg.c	  ext_begin(out, GTLS_EXT_RENEGOTIATION_INFO, \&at);\n  gtls_buf_u8(out, 0);\n  gtls_buf_end(out, at, 2);\n	  (void)0;\n	testServer12	Server12Flight.AnRsaServerAnswersWithTheWholeFirstFlight
server12-ems-empty	src/msg/msg.c	    if (e->len != 0) {\n      return GTLS_ERR_CORRUPT; /* RFC 7627 section 5.1: the extension is empty */	    if (0) {\n      return GTLS_ERR_CORRUPT; /* RFC 7627 section 5.1: the extension is empty */	testServer12	Server12Hello.WhatA12HelloMustCarry
server12-renegotiation-scsv	src/msg/msg.c	      t.renegotiation_scsv = 1;	      t.renegotiation_scsv = 0;	testServer12sim	Matrix12Server.TheRenegotiationScsvAloneConnectsAndIsAnsweredWithTheExtension
tls12-write-key-limit	src/client/client.c	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 1,\n        c->limits.max_records_per_key);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);\n  }\n  /* The client's Finished	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 1,\n        0);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);\n  }\n  /* The client's Finished	testClient12	Records12.AtTheKeyUsageLimitTheClientSendsCloseNotifyAndTheWriteIsALimit
resume12-write-key-limit	src/client/client.c	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 1,\n        c->limits.max_records_per_key);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);\n  }\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 1,\n        0);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);\n  }\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);	testResume12	Resume12.ResumedTheClientsWriteKeyHasTheKeyUsageLimit
tls12-key-direction	src/client/client.c	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 1,\n        c->limits.max_records_per_key);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);\n  }\n  /* The client's Finished	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 0,\n        c->limits.max_records_per_key);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 1, 0);\n  }\n  /* The client's Finished	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
resume12-key-direction	src/client/client.c	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 1,\n        c->limits.max_records_per_key);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 0, 0);\n  }\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);	    result = gtls_record12_keys_install(\&c->sec.wr, suite, \&c->scratch.keys12, 0,\n        c->limits.max_records_per_key);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_record12_keys_install(\&c->sec.rd, suite, \&c->scratch.keys12, 1, 0);\n  }\n  (void)gsec_wipe(\&c->scratch.keys12, sizeof c->scratch.keys12);	testResume12	Resume12.ATicketResumesInAnAbbreviatedHandshakeForEverySuite
tls12-ske-signed-client-random	src/client/client.c	memcpy(content, c->hello.data + 6, GTLS_TLS12_RANDOM_LEN);	memset(content, 0, GTLS_TLS12_RANDOM_LEN);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
tls12-ske-signed-server-random	src/client/client.c	memcpy(content + GTLS_TLS12_RANDOM_LEN, c->server_random, GTLS_TLS12_RANDOM_LEN);	memset(content + GTLS_TLS12_RANDOM_LEN, 0, GTLS_TLS12_RANDOM_LEN);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
tls12-ske-signed-params	src/client/client.c	memcpy(content + 2u * GTLS_TLS12_RANDOM_LEN, ske.params, ske.params_len);	memset(content + 2u * GTLS_TLS12_RANDOM_LEN, 0, ske.params_len);	testClient12	Handshake12.EverySuiteGroupAndFittingSchemeOverEveryKeyKind
server12-ske-signed-client-random	src/server/server.c	memcpy(content, c->client_random, GTLS_TLS12_RANDOM_LEN);	memset(content, 0, GTLS_TLS12_RANDOM_LEN);	testServer12	Server12Flight.ThisLibrarysClientAcceptsTheFlight
server12-ske-signed-server-random	src/server/server.c	memcpy(content + GTLS_TLS12_RANDOM_LEN, c->server_random, GTLS_TLS12_RANDOM_LEN);	memset(content + GTLS_TLS12_RANDOM_LEN, 0, GTLS_TLS12_RANDOM_LEN);	testServer12	Server12Flight.ThisLibrarysClientAcceptsTheFlight
server12-ske-signed-params	src/server/server.c	memcpy(content + 2u * GTLS_TLS12_RANDOM_LEN, params.data, params.len);	memset(content + 2u * GTLS_TLS12_RANDOM_LEN, 0, params.len);	testServer12	Server12Flight.ThisLibrarysClientAcceptsTheFlight
tls12-ske-shared-secret	src/client/client.c	  if (result != GTLS_OK) {\n    return gtls_conn_illegal(c); /* not a point, or one of small order */\n  }	  (void)0;	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/X25519AllZero
tls12-ske-point-on-curve	src/client/client.c	  return r == GSEC_OK ? GTLS_OK : GTLS_ERR_PROTOCOL;	  return (r \| 1) ? GTLS_OK : GTLS_ERR_PROTOCOL;	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/X25519AllZero:Matrix/Failures12.FailWithTheirOwnResultAndAlert/P256OffTheCurve
server12-cke-point-on-curve	src/client/client.c	  return r == GSEC_OK ? GTLS_OK : GTLS_ERR_PROTOCOL;	  return (r \| 1) ? GTLS_OK : GTLS_ERR_PROTOCOL;	testServer12	Server12ClientFlight.APointOfTheWrongShapeIsIllegal
tls12-key-block-client-key	src/schedule/schedule12.c	memcpy(out->client_key, block, klen);	memcpy(out->client_key, block + klen, klen);	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-key-block-client-iv	src/schedule/schedule12.c	memcpy(out->client_iv, block + 2u * klen, ivlen);	memcpy(out->client_iv, block + 2u * klen + ivlen, ivlen);	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-key-block-server-iv	src/schedule/schedule12.c	memcpy(out->server_iv, block + 2u * klen + ivlen, ivlen);	memcpy(out->server_iv, block + 2u * klen, ivlen);	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-server-finished-label	src/schedule/schedule12.c	static const char kServerFinished[] = "server finished";	static const char kServerFinished[] = "client finished";	testSchedule12	Traces/Schedule12Trace.Keys*
tls12-install-key-direction	src/record/record.c	memcpy(k->key, client_write ? keys->client_key : keys->server_key, key_len);	memcpy(k->key, keys->client_key, key_len);	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-install-iv-direction	src/record/record.c	memcpy(k->iv, client_write ? keys->client_iv : keys->server_iv, iv_len);	memcpy(k->iv, keys->client_iv, iv_len);	testRecord12	Traces/Record12Trace.EveryRecordOpens*
tls12-explicit-read	src/record/record.c	  nonce12(k, body);	  nonce12(k, aad);	testRecord12	Record12.AnExplicitPartThatIsNotTheSequenceNumberOpens
session12-version-known	src/session/session.c	  } else if (session->version != 0x0303u) {\n    return GTLS_ERR_INVALID;	  } else if (0) {\n    return GTLS_ERR_INVALID;	testResume12	Resume12.ASessionOfAnotherProtocolVersionIsNotOffered
tls12-suite-known	src/client/context.c	    if ((unsigned)default_tls12_suites[i] == v) {	    if ((unsigned)default_tls12_suites[i] == v \|\| 1) {	testClient	Context12.TheTls12SuiteListIsCheckedAndBelongsOnlyToATls12Context
tls12-sentinel-tls11	src/client/client.c	  if (sentinel == 3 \|\|\n	  if (0 \|\|\n	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Tls11Sentinel*
tls12-sentinel-tls12	src/client/client.c	      (sentinel == 2 \&\& (c->context->versions \& GTLS_VERSION_TLS13) != 0)) {	      (0 \&\& sentinel == 2)) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Tls12SentinelToADualClient
tls12-sentinel-gate	src/client/client.c	      (sentinel == 2 \&\& (c->context->versions \& GTLS_VERSION_TLS13) != 0)) {	      (sentinel == 2)) {	testNegative12	Failures12.TheTls12SentinelIsNoDowngradeForATls12OnlyClient
tls12-warning-no-renegotiation	src/client/stream.c	    case GTLS_ALERT_USER_CANCELED:\n    case GTLS_ALERT_UNRECOGNIZED_NAME:	    case GTLS_ALERT_USER_CANCELED:\n    case 100u:\n    case GTLS_ALERT_UNRECOGNIZED_NAME:	testClient12	Records12.AlertsUnderKeysFollowTheLevelRules
server12-warning-no-renegotiation	src/client/stream.c	    case GTLS_ALERT_USER_CANCELED:\n    case GTLS_ALERT_UNRECOGNIZED_NAME:	    case GTLS_ALERT_USER_CANCELED:\n    case 100u:\n    case GTLS_ALERT_UNRECOGNIZED_NAME:	testServer12	Server12ClientFlight.AWarningTheServerCanIgnoreIsIgnored
server12-suite-offered-cbc	src/server/server.c	      if (!offered_suite(o, suite)) {\n        continue;\n      }\n      for (i = 0; i < x->identity_count	      if (0) {\n        continue;\n      }\n      for (i = 0; i < x->identity_count	testServer12	Server12Hello.WhatA12HelloMustCarry
tls12-compression	src/client/client.c	  if (sh->compression != 0 \|\| !offered_suite12(c, sh->suite)) {	  if (!offered_suite12(c, sh->suite)) {	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/Compression
tls12-wait-ccs-message	src/client/client.c	      /* WAIT_CCS12: the server's ChangeCipherSpec comes next, not a message. */\n      return gtls_conn_unexpected(c);	      /* WAIT_CCS12: the server's ChangeCipherSpec comes next, not a message. */\n      return on_finished12(c, msg, msg_len, now);	testNegative12	StateTable12.EveryMessageTypeInEveryWaitingState
tls12-wait-cert12-type	src/client/client.c	    case GTLS_STATE_WAIT_CERT12:\n      if (type != GTLS_HS_CERTIFICATE) {	    case GTLS_STATE_WAIT_CERT12:\n      if (0) {	testNegative12	StateTable12.EveryMessageTypeInEveryWaitingState
tls12-wait-ske-type	src/client/client.c	      if (type != GTLS_HS_SERVER_KEY_EXCHANGE) {\n        return gtls_conn_unexpected(c);	      if (0) {\n        return gtls_conn_unexpected(c);	testNegative12	StateTable12.EveryMessageTypeInEveryWaitingState
tls12-wait-shd-type	src/client/client.c	      if (type != GTLS_HS_SERVER_HELLO_DONE) {\n        return gtls_conn_unexpected(c);	      if (0) {\n        return gtls_conn_unexpected(c);	testNegative12	StateTable12.EveryMessageTypeInEveryWaitingState
tls12-wait-fin12-type	src/client/client.c	    case GTLS_STATE_WAIT_FIN12:\n      if (type != GTLS_HS_FINISHED) {	    case GTLS_STATE_WAIT_FIN12:\n      if (0) {	testResume12	Resume12.EveryMessageTypeInEachStateOfTheAbbreviatedHandshake
abbrev12-wait-ccs-message	src/client/client.c	      /* WAIT_CCS12: the server's ChangeCipherSpec comes next, not a message. */\n      return gtls_conn_unexpected(c);	      /* WAIT_CCS12: the server's ChangeCipherSpec comes next, not a message. */\n      return on_finished12(c, msg, msg_len, now);	testResume12	Resume12.EveryMessageTypeInEachStateOfTheAbbreviatedHandshake
server12-wait-cke-type	src/server/server.c	    case GTLS_STATE_S_WAIT_CKE:\n      if (type != GTLS_HS_CLIENT_KEY_EXCHANGE) {	    case GTLS_STATE_S_WAIT_CKE:\n      if (0) {	testServer12	Server12State.EveryMessageTypeInEveryStateOfTheFullHandshake
server12-wait-ccs12-message	src/server/server.c	      /* The client's ChangeCipherSpec comes next, not a message. */\n      return gtls_conn_unexpected(c);	      /* The client's ChangeCipherSpec comes next, not a message. */\n      return on_client_finished12(c, msg, msg_len, now);	testServer12	Server12State.EveryMessageTypeInEveryStateOfTheFullHandshake
abbrev12-server-finished-only	src/server/server.c	    case GTLS_STATE_S_WAIT_FIN12:\n      if (type != GTLS_HS_FINISHED) {	    case GTLS_STATE_S_WAIT_FIN12:\n      if (0) {	testServerresume12	ServerResume12.EveryMessageTypeInEachStateOfTheAbbreviatedHandshake
tls13-suites-without-tls13	src/client/context.c	  if ((config->versions \& GTLS_VERSION_TLS13) == 0 \&\& config->suite_count != 0) {	  if (0) {	testClient	Context12.ATls13SuiteListBelongsOnlyToAContextWithTls13
prf12-no-area-wipe	src/schedule/schedule12.c	if (out == NULL \|\| out_len == 0) {\n    return GTLS_ERR_INVALID;\n  }\n  if (w == NULL \|\| hlen == 0 \|\|	if (out == NULL \|\| out_len == 0 \|\| w == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  if (hlen == 0 \|\|	testSchedule12	Schedule12Args.AMissingWorkAreaIsRefusedAndTheOutputWiped
master12-no-area-wipe	src/schedule/schedule12.c	if (out48 == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  if (w == NULL \|\| hlen == 0	if (out48 == NULL \|\| w == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  if (hlen == 0	testSchedule12	Schedule12Args.AMissingWorkAreaIsRefusedAndTheOutputWiped
keys12-no-area-wipe	src/schedule/schedule12.c	(void)gsec_wipe(out, sizeof *out);\n  if (w == NULL) {\n    return GTLS_ERR_INVALID;\n  }	if (w == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  (void)gsec_wipe(out, sizeof *out);	testSchedule12	Schedule12Args.AMissingWorkAreaIsRefusedAndTheOutputWiped
finished12-no-area-wipe	src/schedule/schedule12.c	if (out12 == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  if (w == NULL \|\| hlen == 0	if (out12 == NULL \|\| w == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  if (hlen == 0	testSchedule12	Schedule12Args.AMissingWorkAreaIsRefusedAndTheOutputWiped
master12-refusal-writes	src/schedule/schedule12.c	if (w == NULL \|\| hlen == 0 \|\| pms == NULL	if (w != NULL) {\n    w->a[0] = 1u;\n  }\n  if (w == NULL \|\| hlen == 0 \|\| pms == NULL	testSchedule12	Schedule12Wipe.TheMasterSecretAndTheKeysLeaveTheirWorkAreaZero
offered-u16-absent	src/client/client.c	e = gtls_msg_find_ext(v.exts, v.ext_count, type);\n  if (e == NULL) {\n    return 0;\n  }	e = gtls_msg_find_ext(v.exts, v.ext_count, type);\n  if (e == NULL) {\n    return 1;\n  }	testNegative12	Failures12.ARawHelloWhoseListsDoNotParseOffersNothingFromThem
offered-u16-unparsed	src/client/client.c	if (gtls_reader_vector(\&r, 2, 2, 0, \&list) != GTLS_OK) {\n    return 0;\n  }\n  while (gtls_reader_left(\&list) >= 2u) {	if (gtls_reader_vector(\&r, 2, 2, 0, \&list) != GTLS_OK) {\n    return 1;\n  }\n  while (gtls_reader_left(\&list) >= 2u) {	testNegative12	Failures12.ARawHelloWhoseListsDoNotParseOffersNothingFromThem
offered-alpn-unparsed	src/client/client.c	if (gtls_reader_vector(\&r, 2, 2, 0, \&list) != GTLS_OK) {\n    return 0;\n  }\n  while (gtls_reader_left(\&list) != 0) {	if (gtls_reader_vector(\&r, 2, 2, 0, \&list) != GTLS_OK) {\n    return 1;\n  }\n  while (gtls_reader_left(\&list) != 0) {	testNegative12	Failures12.ARawHelloWhoseListsDoNotParseOffersNothingFromThem
buf-free-wipe	src/msg/msg.c	    (void)gsec_wipe(b->data, b->cap);\n    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	testWipe	WipePlaintext.*
buf-free-wipe-early	src/msg/msg.c	    (void)gsec_wipe(b->data, b->cap);\n    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	testWipe	WipeEarly.*
buf-grow-wipe	src/msg/msg.c	memcpy(grown, b->data, b->len);\n      (void)gsec_wipe(b->data, b->cap);	memcpy(grown, b->data, b->len);	testWipe	WipePlaintext.*
conn-leaf-wipe	src/client/client.c	(void)gsec_wipe(c->leaf, c->leaf_len);	(void)c->leaf_len;	testWipe	WipePlaintext.*
session-free-wipe-tls12	src/session/session.c	  (void)gsec_wipe(s, sizeof *s);\n  gcu_allocator_free(allocator, ticket);	  gcu_allocator_free(allocator, ticket);	testWipe	WipeTls12.NoSecretOfAFullOrAResumedConversationReachesAFreedBlock
conn-free-wipe-tls12	src/client/client.c	  (void)gsec_wipe(c, sizeof *c);\n  gcu_allocator_free(allocator, c);	  (void)0; /* planted */\n  gcu_allocator_free(allocator, c);	testWipe	WipeTls12.*
wire-growth-oom-result	src/record/record.c	      out->err = GTLS_OK; /* the buffer is as it was */\n      return result;	      out->err = GTLS_OK; /* the buffer is as it was */\n      return result == GTLS_ERR_OOM ? GTLS_ERR_INTERNAL : result;	testWire	WireGrowth.*
random12-server-draw-ignored	src/server/server.c	    result = gtls_conn_draw(c, random, GTLS_TLS12_RANDOM_LEN);	    (void)gtls_conn_draw(c, random, GTLS_TLS12_RANDOM_LEN);	testAlloc12	Flows/Random12Sweep.*
random13-server-draw-ignored	src/server/server.c	  result = gtls_conn_draw(c, sp.random, 32);	  (void)gtls_conn_draw(c, sp.random, 32);	testAlloc12	Random13Sweep.*
sid-session-oom-silent	src/client/client.c	    result = s == NULL ? gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR)	    result = s == NULL ? GTLS_OK	testAlloc12	Alloc12SessionId.*
wire-growth-plain-oom-result	src/msg/msg.c	      b->err = GTLS_ERR_OOM;\n      return b->err;\n    }\n    if (b->data != NULL) {	      b->err = GTLS_ERR_INTERNAL;\n      return b->err;\n    }\n    if (b->data != NULL) {	testWire	WireGrowth.*
cr13-missing-sig-algs	src/msg/msg.c	  if (!has_sig_algs) {	  if (0 \&\& !has_sig_algs) {	testCertrequest	CertRequest13.WithoutSignatureAlgorithmsItIsMissingExtension
cr13-missing-alert	src/msg/msg.c	cr_fail(GTLS_ERR_PROTOCOL, GTLS_ALERT_MISSING_EXTENSION, alert);	cr_fail(GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER, alert);	testCertrequest	CertRequest13.WithoutSignatureAlgorithmsItIsMissingExtension
cr13-forbidden	src/msg/msg.c	    if (cr_forbidden(e->type)) {	    if (0) {	testCertrequest	CertRequest13.AnExtensionThisLibraryNamesThatIsNotForARequestIsIllegalParameter
cr13-forbidden-one	src/msg/msg.c	    case GTLS_EXT_POST_HANDSHAKE_AUTH:\n    case GTLS_EXT_KEY_SHARE:	    case GTLS_EXT_KEY_SHARE:	testCertrequest	CertRequest13.AnExtensionThisLibraryNamesThatIsNotForARequestIsIllegalParameter
cr13-duplicate-alert	src/msg/msg.c	  if (result == GTLS_ERR_PROTOCOL) {\n    return cr_fail(result, GTLS_ALERT_ILLEGAL_PARAMETER, alert);	  if (0) {\n    return cr_fail(result, GTLS_ALERT_ILLEGAL_PARAMETER, alert);	testCertrequest	CertRequest13.TwoExtensionsOfOneTypeAreIllegalParameter
cr13-empty-block	src/msg/msg.c	  if (result == GTLS_OK \&\& ext_count == 0) {	  if (0) {	testCertrequest	CertRequest13.AnEmptyExtensionBlockIsADecodeError
cr-schemes-empty	src/msg/msg.c	gtls_reader_vector(r, 2, 2, 0xfffeu, \&list);	gtls_reader_vector(r, 2, 0, 0xfffeu, \&list);	testCertrequest	CertRequest*
cr-schemes-odd	src/msg/msg.c	  if (result == GTLS_OK \&\& whole) {\n    result = gtls_reader_end(r);\n  }\n  if (result == GTLS_OK \&\& (list.len \& 1u) != 0) {	  if (result == GTLS_OK \&\& whole) {\n    result = gtls_reader_end(r);\n  }\n  if (0) {	testCertrequest	CertRequest*
cr-schemes-whole	src/msg/msg.c	  if (result == GTLS_OK \&\& whole) {	  if (result == GTLS_OK \&\& whole \&\& 0) {	testCertrequest	CertRequest13.SignatureListsMustBeNonEmptyEvenAndWhole
cr-schemes-cap	src/msg/msg.c	  if (list.len > 2u * GTLS_CH_LIST_MAX) {	  if (list.len > 2u * GTLS_CH_LIST_MAX + 2u) {	testCertrequest	CertRequest*
cr-schemes-cap-edge	src/msg/msg.c	  if (list.len > 2u * GTLS_CH_LIST_MAX) {	  if (list.len >= 2u * GTLS_CH_LIST_MAX) {	testCertrequest	CertRequest*
cr-names-shape	src/msg/msg.c	    if (gcert_x509_name_equal(dn.p, dn.len, dn.p, dn.len) == GCERT_ERR_CORRUPT) {	    if (0) {	testCertrequest	CertRequest*
cr-names-count	src/msg/msg.c	    if (++n > limits->max_ca_names \|\| dn.len > limits->max_ca_name_bytes) {	    if ((++n > limits->max_ca_names \&\& 0) \|\| dn.len > limits->max_ca_name_bytes) {	testCertrequest	CertRequestLimits.MaxCaNamesBoundsTheListInEitherVersion
cr-names-count-edge	src/msg/msg.c	    if (++n > limits->max_ca_names \|\| dn.len > limits->max_ca_name_bytes) {	    if (++n >= limits->max_ca_names \|\| dn.len > limits->max_ca_name_bytes) {	testCertrequest	CertRequestLimits.MaxCaNamesBoundsTheListInEitherVersion
cr-names-bytes	src/msg/msg.c	    if (++n > limits->max_ca_names \|\| dn.len > limits->max_ca_name_bytes) {	    if (++n > limits->max_ca_names) {	testCertrequest	CertRequestLimits.MaxCaNameBytesBoundsEachNameInEitherVersion
cr-names-bytes-edge	src/msg/msg.c	    if (++n > limits->max_ca_names \|\| dn.len > limits->max_ca_name_bytes) {	    if (++n > limits->max_ca_names \|\| dn.len >= limits->max_ca_name_bytes) {	testCertrequest	CertRequestLimits.MaxCaNameBytesBoundsEachNameInEitherVersion
cr-names-walk	src/msg/msg.c	  *off += 2u + n;	  *off += 2u + n / 2u;	testCertrequest	CertRequest*
cr13-authorities-empty	src/msg/msg.c	  result = gtls_reader_vector(\&r, 2, 3, 0, \&list);	  result = gtls_reader_vector(\&r, 2, 0, 0, \&list);	testCertrequest	CertRequest13.TheAuthoritiesListIsNeverEmptyAndHoldsOnlyNames
cr13-authorities-trailing	src/msg/msg.c	  result = gtls_reader_vector(\&r, 2, 3, 0, \&list);\n  if (result == GTLS_OK) {\n    result = gtls_reader_end(\&r);\n  }	  result = gtls_reader_vector(\&r, 2, 3, 0, \&list);	testCertrequest	CertRequest13.TheAuthoritiesListIsNeverEmptyAndHoldsOnlyNames
cr13-filters-cap	src/msg/msg.c	    if (++n > limits->max_oid_filters) {	    if (++n > limits->max_oid_filters \&\& 0) {	testCertrequest	CertRequestLimits.MaxOidFiltersBoundsTheFilters
cr13-filters-cap-edge	src/msg/msg.c	    if (++n > limits->max_oid_filters) {	    if (++n >= limits->max_oid_filters) {	testCertrequest	CertRequestLimits.MaxOidFiltersBoundsTheFilters
cr13-filter-oid-empty	src/msg/msg.c	    result = gtls_reader_vector(\&list, 1, 1, 0, \&oid);	    result = gtls_reader_vector(\&list, 1, 0, 0, \&oid);	testCertrequest	CertRequest13.OidFiltersMayBeEmptyAndEachOidIsNot
cr13-filters-trailing	src/msg/msg.c	  result = gtls_reader_vector(\&r, 2, 0, 0, \&list);\n  if (result == GTLS_OK) {\n    result = gtls_reader_end(\&r);\n  }\n  if (result != GTLS_OK) {\n    return result;\n  }\n  while (gtls_reader_left(\&list) != 0) {\n    GTLS_Reader oid;	  result = gtls_reader_vector(\&r, 2, 0, 0, \&list);\n  if (result != GTLS_OK) {\n    return result;\n  }\n  while (gtls_reader_left(\&list) != 0) {\n    GTLS_Reader oid;	testCertrequest	CertRequest13.OidFiltersMayBeEmptyAndEachOidIsNot
cr13-filter-walk	src/msg/msg.c	  *off = at + 3u + o + v;	  *off = at + 3u + o;	testCertrequest	CertRequest13.EveryExtensionItCarriesIsRead
cr12-types-empty	src/msg/msg.c	  result = gtls_reader_vector(\&r, 1, 1, 0, \&types);	  result = gtls_reader_vector(\&r, 1, 0, 0, \&types);	testCertrequest	CertRequest12.EachShapeRuleIsADecodeError
cr12-trailing	src/msg/msg.c	  if (result == GTLS_OK \&\& gtls_reader_left(\&r) != 0) {	  if (0) {	testCertrequest	CertRequest12.EachShapeRuleIsADecodeError
cr13-builder-context	src/msg/msg.c	(p->context == NULL \&\& p->context_len != 0) \|\| p->context_len > 255u \|\|	(p->context == NULL \&\& p->context_len != 0) \|\| p->context_len > 256u \|\|	testCertrequest	CertRequestBuilder.*
cr-builder-sig-algs	src/msg/msg.c	  if (p->sig_algs == NULL \|\| p->sig_alg_count == 0 \|\|	  if (p->sig_algs == NULL \|\|	testCertrequest	CertRequestBuilder.*
cr-builder-dn-shape	src/msg/msg.c	    if (p->authorities[i] == NULL \|\| p->authority_lens[i] > 0xffffu \|\|\n        gcert_x509_name_equal(p->authorities[i], p->authority_lens[i],\n            p->authorities[i], p->authority_lens[i]) != GCERT_OK) {	    if (p->authorities[i] == NULL \|\| p->authority_lens[i] > 0xffffu) {	testCertrequest	CertRequestBuilder.*
cr-builder-sig-cap	src/msg/msg.c	  if (p->sig_alg_count > GTLS_CH_LIST_MAX \|\| p->sig_alg_cert_count > GTLS_CH_LIST_MAX) {	  if (p->sig_alg_cert_count > GTLS_CH_LIST_MAX) {	testCertrequest	CertRequestBuilder.*
cr-builder-sig-cert-cap	src/msg/msg.c	  if (p->sig_alg_count > GTLS_CH_LIST_MAX \|\| p->sig_alg_cert_count > GTLS_CH_LIST_MAX) {	  if (p->sig_alg_count > GTLS_CH_LIST_MAX) {	testCertrequest	CertRequestBuilder.*
cr13-builder-foreign	src/msg/msg.c	p->context_len > 255u \|\|\n      p->cert_type_count != 0) {	p->context_len > 255u) {	testCertrequest	CertRequestBuilder.*
cr12-builder-foreign-context	src/msg/msg.c	      p->context_len != 0 \|\| p->sig_alg_cert_count != 0 \|\| p->status_request) {	      p->sig_alg_cert_count != 0 \|\| p->status_request) {	testCertrequest	CertRequestBuilder.*
cr12-builder-foreign-sig-cert	src/msg/msg.c	      p->context_len != 0 \|\| p->sig_alg_cert_count != 0 \|\| p->status_request) {	      p->context_len != 0 \|\| p->status_request) {	testCertrequest	CertRequestBuilder.*
cr12-builder-foreign-status-request	src/msg/msg.c	      p->context_len != 0 \|\| p->sig_alg_cert_count != 0 \|\| p->status_request) {	      p->context_len != 0 \|\| p->sig_alg_cert_count != 0) {	testMsg	CertRequestStatus.*
cert12-server-never-empty	src/msg/msg.c	  if (count == 0) {\n    return GTLS_ERR_INVALID; /* a server's Certificate is never empty */\n  }\n  return gtls_msg_build_client_certificate12	  if (0) {\n    return GTLS_ERR_INVALID; /* a server's Certificate is never empty */\n  }\n  return gtls_msg_build_client_certificate12	testCertrequest	Certificate12Client.*
cr-walk-dn-fit	src/msg/msg.c	  if (n > cr->authorities_len - *off - 2u) {	  if (0 \&\& n > cr->authorities_len - *off - 2u) {	testCertrequest	CertRequestBuilder.TheWalkersStopAtAnEntryThatDoesNotFit
cr-walk-filter-oid	src/msg/msg.c	  if (end - at - 1u < o + 2u) {	  if (0 \&\& end - at - 1u < o + 2u) {	testCertrequest	CertRequestBuilder.TheWalkersStopAtAnEntryThatDoesNotFit
cr-walk-filter-values	src/msg/msg.c	  if (end - at - 3u - o < v) {	  if (0 \&\& end - at - 3u - o < v) {	testCertrequest	CertRequestBuilder.TheWalkersStopAtAnEntryThatDoesNotFit
cr12-builder-types	src/msg/msg.c	      p->cert_type_count == 0 \|\| p->cert_type_count > 255u \|\|	      p->cert_type_count > 255u \|\|	testCertrequest	CertRequestBuilder.*
cr13-builder-sig-cert	src/msg/msg.c	  if (p->sig_alg_cert_count != 0) {\n    write_schemes(out, GTLS_EXT_SIGNATURE_ALGORITHMS_CERT, p->sig_algs_cert,\n        p->sig_alg_cert_count);\n  }\n  if (p->authority_count != 0) {	  if (p->authority_count != 0) {	testCertrequest	CertRequestBuilder.*
cr-builder-names-limit	src/msg/msg.c	    (void)gtls_buf_append(b, p->authorities[i], p->authority_lens[i]);\n  }\n  gtls_buf_end(b, list, 2);	    (void)gtls_buf_append(b, p->authorities[i], p->authority_lens[i]);\n  }\n  if (b->err == GTLS_OK) { b->data[list] = (unsigned char)((b->len - list - 2u) >> 8); b->data[list + 1u] = (unsigned char)(b->len - list - 2u); }	testCertrequest	CertRequestBuilder.AnArgumentTheMessageNeedsIsRefusedAndAListTooLongIsALimit
cert13-context-echo	src/msg/msg.c	  gtls_buf_u8(out, (unsigned)context_len); /* certificate_request_context: the request's, or empty */\n  (void)gtls_buf_append(out, context, context_len);	  gtls_buf_u8(out, 0);	testCertrequest	CertificateWithContext.*
cert13-server-never-empty	src/msg/msg.c	  if (count == 0) {\n    return GTLS_ERR_INVALID; /* a server's Certificate is never empty */\n  }\n  return gtls_msg_build_certificate_ctx	  if (0) {\n    return GTLS_ERR_INVALID; /* a server's Certificate is never empty */\n  }\n  return gtls_msg_build_certificate_ctx	testCertrequest	CertificateWithContext.*
cert-count-cap	src/msg/msg.c	  if (count > GTLS_CERT_MAX \|\| (count != 0 \&\& (der == NULL \|\| der_len == NULL))) {	  if (count > GTLS_CERT_MAX + 1u \|\| (count != 0 \&\& (der == NULL \|\| der_len == NULL))) {	testCertrequest	Certificate*
cert12-client-empty	src/msg/msg.c	  return parse_certificate12(body, len, limits, 1, out);	  return parse_certificate12(body, len, limits, 0, out);	testCertrequest	Certificate12Client.*
cert12-server-empty	src/msg/msg.c	  return parse_certificate12(body, len, limits, 0, out);	  return parse_certificate12(body, len, limits, 1, out);	testCertrequest	Certificate12Client.*
pha-parse-empty	src/msg/msg.c	  if (e->len != 0) {\n    return GTLS_ERR_CORRUPT; /* struct {} PostHandshakeAuth: nothing in it */	  if (e->len != 0 \&\& 0) {\n    return GTLS_ERR_CORRUPT; /* struct {} PostHandshakeAuth: nothing in it */	testCertrequest	PostHandshakeAuth.*
pha-hello-needs-13	src/msg/msg.c	(p->post_handshake_auth \&\& !v13) \|\|	0 \|\|	testCertrequest	PostHandshakeAuth.*
pha-hello-written	src/msg/msg.c	  if (p->post_handshake_auth) {\n    ext_begin(out, GTLS_EXT_POST_HANDSHAKE_AUTH, \&at);	  if (0) {\n    ext_begin(out, GTLS_EXT_POST_HANDSHAKE_AUTH, \&at);	testCertrequest	PostHandshakeAuth.*
raw-not-held	src/msg/raw_transcript.c	  if (!t->held) {\n    return GTLS_OK;\n  }	  if (0) {\n    return GTLS_OK;\n  }	testCertrequest	RawTranscript.*
raw-append-null	src/msg/raw_transcript.c	  if (t == NULL) {\n    return GTLS_ERR_INVALID;\n  }\n  if (!t->held) {	  if (t == NULL) {\n    return GTLS_OK;\n  }\n  if (!t->held) {	testCertrequest	RawTranscript.*
raw-start-held	src/msg/raw_transcript.c	  if (t == NULL \|\| t->held) {	  if (t == NULL) {	testCertrequest	RawTranscript.*
raw-cap	src/msg/raw_transcript.c	  gtls_buf_init(\&t->buf, allocator, max);	  gtls_buf_init(\&t->buf, allocator, max + max / 2u + 64u);	testCertrequest	RawTranscript.*
raw-cap-edge	src/msg/raw_transcript.c	  gtls_buf_init(\&t->buf, allocator, max);	  gtls_buf_init(\&t->buf, allocator, max != 0 ? max - 1u : 0);	testCertrequest	RawTranscript.*
raw-end-free	src/msg/raw_transcript.c	  gtls_buf_free(\&t->buf); /* wipes the whole block before freeing it */	  (void)0;	testCertrequest	RawTranscript.*
raw-end-wipe	src/msg/msg.c	    (void)gsec_wipe(b->data, b->cap);\n    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	testCertrequest	RawTranscript.*
raw-grow-wipe	src/msg/msg.c	memcpy(grown, b->data, b->len);\n      (void)gsec_wipe(b->data, b->cap);	memcpy(grown, b->data, b->len);	testCertrequest	RawTranscript.EveryBlockItLetsGoOfIsWipedByAGrowthAndAtTheEnd
raw-oom-keeps	src/msg/msg.c	    grown = gcu_allocator_malloc(b->allocator, want);\n    if (grown == NULL) {\n      b->err = GTLS_ERR_OOM;	    grown = gcu_allocator_malloc(b->allocator, want);\n    if (grown == NULL) {\n      gtls_buf_free(b);\n      b->err = GTLS_ERR_OOM;	testCertrequest	RawTranscript.AFailedAllocationKeepsWhatIsHeldAndEveryAllocationCanFail
raw-sticky	src/msg/msg.c	GTLS_Result gtls_buf_append(GTLS_Buf * b, const void * data, size_t n) {\n  if (b->err != GTLS_OK) {\n    return b->err;\n  }	GTLS_Result gtls_buf_append(GTLS_Buf * b, const void * data, size_t n) {	testCertrequest	RawTranscript.*
limit-ca-names-resolve	src/core/core.c	  GTLS_RESOLVE(max_ca_names)	  (void)0;	testCore	Limits.*
limit-ca-name-bytes-resolve	src/core/core.c	  GTLS_RESOLVE(max_ca_name_bytes)	  (void)0;	testCore	Limits.*
limit-oid-filters-resolve	src/core/core.c	  GTLS_RESOLVE(max_oid_filters)	  (void)0;	testCore	Limits.*
limit-ca-names-default	src/core/core.c	  limits->max_ca_names = 1024u;	  limits->max_ca_names = 2048u;	testCertrequest	CertRequestLimits.*
limit-ca-name-bytes-default	src/core/core.c	  limits->max_ca_name_bytes = 4096u;	  limits->max_ca_name_bytes = 8192u;	testCertrequest	CertRequestLimits.*
limit-oid-filters-default	src/core/core.c	  limits->max_oid_filters = 32u;	  limits->max_oid_filters = 64u;	testCertrequest	CertRequestLimits.*
mtls-client-label	src/client/clientauth.c	  n = gtls_cv_content(0, c->scratch.th, hlen, c->scratch.content);\n  cap = gtls_sig_cap(	  n = gtls_cv_content(1, c->scratch.th, hlen, c->scratch.content);\n  cap = gtls_sig_cap(	testClientauth	ClientAnswer.TheChainAndACertificateVerifyUnderTheClientLabelThenTheFinished
mtls-server-checks-client-label	src/client/clientauth.c	  n = gtls_cv_content(0, c->scratch.th, hlen, c->scratch.content);\n  verdict = gcert_x509_verify_signature(	  n = gtls_cv_content(1, c->scratch.th, hlen, c->scratch.content);\n  verdict = gcert_x509_verify_signature(	testClientauth	ClientAuthFlight.*
mtls-cv-without-certificate	src/client/clientauth.c	    result = gtls_transcript_update(t, m.data, m.len);\n  }\n  if (result == GTLS_OK) {\n    result = gtls_conn_queue(c, epoch, m.data, m.len);\n    if (result != GTLS_OK) {\n      gtls_buf_free(\&m);\n      return result; /* gtls_conn_queue() has already failed the connection */	    result = GTLS_OK;\n  }\n  if (result == GTLS_OK) {\n    result = gtls_conn_queue(c, epoch, m.data, m.len);\n    if (result != GTLS_OK) {\n      gtls_buf_free(\&m);\n      return result; /* gtls_conn_queue() has already failed the connection */	testClientauth	ClientAnswer.TheChainAndACertificateVerifyUnderTheClientLabelThenTheFinished
mtls-cv-scheme-unoffered	src/client/clientauth.c	if (!listed(x->accept_algs, x->accept_alg_count, cv.scheme) \|\| !gtls_cv_scheme_ok(cv.scheme) \|\|	if (((void)x, 0) \|\| !gtls_cv_scheme_ok(cv.scheme) \|\|	testClientauth	ClientAuthFlight.*
mtls-cv-scheme-check-skipped	src/client/clientauth.c	if (!listed(x->accept_algs, x->accept_alg_count, cv.scheme) \|\| !gtls_cv_scheme_ok(cv.scheme) \|\|	if (!listed(x->accept_algs, x->accept_alg_count, cv.scheme) \|\|	testClientauth	ClientAuthFlight.*
mtls-cv-scheme-fits-leaf	src/client/clientauth.c	      !gcert_key_scheme_fits((GCERT_SigScheme)cv.scheme, leaf.key)) {\n    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);	      0) {\n    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);	testClientauth	ClientAuthFlight.*
mtls-require-takes-empty	src/client/clientauth.c	    if (mode == GTLS_CLIENT_AUTH_REQUIRE) {\n      return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_CERTIFICATE_REQUIRED	    if ((void)mode, 0) {\n      return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_CERTIFICATE_REQUIRED	testClientauth	ClientAuth.RequireMode*
mtls-server-auth-leaf-as-client	src/client/verify.c	if (gcert_x509_purpose(\&leaf, purpose) != GCERT_OK) {	if (!server \&\& gcert_x509_purpose(\&leaf, purpose) != GCERT_OK) {	testClientauth	ClientAuthRefused.EachChainCheckHasItsResultAndAlertInEitherInterface
mtls-server-context-echo	src/client/clientauth.c	  if (cert.context_len != ctx_len \|\|\n      (ctx_len	  if ((ctx_len	testClientauth	ClientAuthFlight.*
mtls-server-sig-algs-cert-ignored	src/client/clientauth.c	    if (result == GTLS_OK \&\& c->context->sig_alg_cert_count != 0) {	    if (0) {	testClientauth	ClientAuthRefused.AChainSignedOutsideTheServersSignatureAlgorithmsCertIsUnsupported
mtls-policy-refusal-ignored	src/client/clientauth.c	  if (x->peer_policy(x->peer_policy_user, c, \&peer) != 1) {	  if ((void)x->peer_policy(x->peer_policy_user, c, \&peer), 0) {	testClientauth	ClientAuthRefused.The*Policy*
mtls-policy-only-one-accepts	src/client/clientauth.c	  if (x->peer_policy(x->peer_policy_user, c, \&peer) != 1) {	  if (x->peer_policy(x->peer_policy_user, c, \&peer) == 0) {	testClientauth	ClientAuthRefused.TheServersPolicyCallbackRefusesAfterTheChecksAndSeesTheChain
mtls-policy-tls12-client	src/client/client.c	  result = gtls_conn_run_peer_policy(c);\n  if (result == GTLS_OK) {\n    result = gtls_client_send_certificate12(c);	  result = GTLS_OK;\n  if (result == GTLS_OK) {\n    result = gtls_client_send_certificate12(c);	testClientauth	ClientAuthRefused.TheClientsPolicyCallbackRefusesATls12ServersChainToo
mtls-policy-tls13-client	src/client/client.c	  result = gtls_conn_run_peer_policy(c);\n  if (result != GTLS_OK) {\n    return result;\n  }\n  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);	  result = GTLS_OK;\n  if (result != GTLS_OK) {\n    return result;\n  }\n  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);	testClientauth	ClientAuthRefused.TheClientsPolicyCallbackRefusesTheServersChain
mtls-entry-extensions	src/client/clientauth.c	  if (cert.has_sct \|\| cert.has_unknown_entry_ext \|\|\n      (cert.staple_count != 0 \&\& !c->cr_status_asked)) {	  if (0) {	testClientauth	ClientAuthFlight.*
mtls-purpose-alert-by-role	src/client/clientauth.c	      return c->role == GTLS_ROLE_SERVER ? GTLS_ALERT_UNSUPPORTED_CERTIFICATE\n                                         : GTLS_ALERT_BAD_CERTIFICATE;	      return (void)c, GTLS_ALERT_BAD_CERTIFICATE;	testClientauth	ClientAuthRefused.EachChainCheckHasItsResultAndAlertInEitherInterface
mtls-leaf-kind-usable	src/client/clientauth.c	    } else if (!leaf_kind_usable(c->context, leaf.key, c->version == 0x0303u)) {	    } else if (0) {	testClientauth	ClientAuthFlight.*
mtls-no-host-check-for-a-client	src/client/verify.c	  if (!server \&\& gcert_x509_verify_host(	  if (gcert_x509_verify_host(	testClientauth	ClientAuth.EachKindOfClientKeyAuthenticatesOverTheStream
mtls-cv-after-chain	src/client/clientauth.c	    c->state = empty ? GTLS_STATE_S_WAIT_FIN : GTLS_STATE_S_WAIT_CV;	    c->state = GTLS_STATE_S_WAIT_FIN;	testClientauth	ClientAuthFlight.*
mtls-outcome-not-set	src/client/clientauth.c	  c->cauth = c->cauth_next;\n  return GTLS_OK;\n}	  return GTLS_OK;\n}	testClientauth	ClientAuth.EachKindOfClientKeyAuthenticatesOverTheStream
mtls-client-outcome-not-set	src/client/clientauth.c	  (void)gsec_wipe(c->scratch.content, sizeof c->scratch.content);\n  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  c->cauth = c->cauth_next;\n	  (void)gsec_wipe(c->scratch.content, sizeof c->scratch.content);\n  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n	testClientauth	ClientAnswer.*
mtls-required-policy-ignored	src/client/verify.c	  inputs.initial_explicit_policy = x->policy_count != 0;	  inputs.initial_explicit_policy = 0;	testClientauth	ClientAuthRefused.TheServersRequiredPolicyIsHeldToTheClientsPath
mtls-required-policy-set-ignored	src/client/verify.c	  inputs.initial_policies = x->policy_count != 0 ? x->policy_ptr : NULL;\n  inputs.initial_policy_lens = x->policy_count != 0 ? x->policy_len : NULL;\n  inputs.initial_policy_count = x->policy_count;	  inputs.initial_policies = NULL;\n  inputs.initial_policy_lens = NULL;\n  inputs.initial_policy_count = 0;	testClientauth	ClientAuthRefused.TheServersRequiredPolicyIsHeldToTheClientsPath
mtls-client-required-policy-ignored	src/client/verify.c	  inputs.initial_explicit_policy = x->policy_count != 0;	  inputs.initial_explicit_policy = conn->role == GTLS_ROLE_SERVER \&\& x->policy_count != 0;	testClientauth	ClientAnswer.TheClientsRequiredPolicyIsHeldToTheServersPath
mtls-hint-list-dropped	src/client/context.c	  p.authorities = count != 0 ? names : NULL;\n  p.authority_lens = count != 0 ? lens : NULL;\n  p.authority_count = count;	  p.authorities = NULL;\n  p.authority_lens = NULL;\n  p.authority_count = 0;\n  (void)names;\n  (void)lens;\n  (void)count;	testClientauth	ClientAuthRequest.*
mtls-hints-ignored	src/client/clientauth.c	            ((fit[i] \& GTLS_FIT_HINTED) != 0 \&\& (fit[suggested] \& GTLS_FIT_HINTED) == 0))) {	            0)) {	testClientauth	ClientAnswer.TheFirstThatFitsAndAHintedOneBeforeIt
mtls-hint-name-limit	src/client/context.c	      } else if (n > 0xffffu) {\n        result = GTLS_ERR_LIMIT;	      } else if (0) {\n        result = GTLS_ERR_LIMIT;	testClientauth	ClientAuthContext.HintsPastWhatTheMessageCarriesAreALimitNeverCutShort
mtls-request-output-limit	src/client/context.c	    if (b.len + (largest != 0 ? largest : GTLS_FLIGHT_RESERVE) > c->limits.max_output_bytes) {	    if (0) {	testClientauth	ClientAuthContext.HintsPastWhatTheMessageCarriesAreALimitNeverCutShort
mtls-policy-oid-well-formed	src/client/context.c	    if (start \&\& oid[i] == 0x80u) {	    if (start \&\& oid[i] == 0x80u \&\& len == 0) {	testClientauth	ClientAuthContext.RequiredPoliciesAreWellFormedOidsAndAtMostSixteen
mtls-mode-none-settings	src/client/context.c	          config->sig_alg_cert_count != 0 \|\| config->ca_hints != GTLS_CA_HINTS_ANCHORS \|\|\n          config->required_policies != NULL \|\| config->required_policy_count != 0 \|\|\n          config->peer_policy != NULL \|\| revocation_set(config)) {	          config->sig_alg_cert_count != 0) {	testClientauth	ClientAuthContext.AServerWithoutAModeRefusesEverySettingThatWouldDoNothing
mtls-mode-needs-trust	src/client/context.c	    } else if (config->trust == NULL) {\n      return GTLS_ERR_INVALID;\n    }	    }	testClientauth	ClientAuthContext.AModeNeedsTrustAndValuesInRangeUnderEitherVersion
mtls12-request-type-rsa	src/client/context.c	    if (rsa) {\n      types[type_count++]	    if (rsa \&\& 0) {\n      types[type_count++]	testClientauth12	ClientAuth12Flight.TheRequestListsTheSchemesAndTheTypesTheyFit
mtls-client-identities-bounded	src/client/context.c	        config->identity_count > GTLS_CLIENT_IDENTITIES_MAX \|\|		testClientauth	ClientAuthContext.AClientRefusesTheServersSettingsAndItsIdentitiesAreBounded
mtls-client-refuses-server-settings	src/client/context.c	  } else if (config->client_auth != GTLS_CLIENT_AUTH_NONE \|\|\n      config->ca_hints != GTLS_CA_HINTS_ANCHORS) {	  } else if (0) {	testClientauth	ClientAuthContext.AClientRefusesTheServersSettingsAndItsIdentitiesAreBounded
slhdsa-leaf-refused	src/client/context.c	  if (gtls_key_kind_is_slhdsa(gcert_key_kind(in->key)) \&\& !key_scheme_listed(x, in->key)) {	  if (0) {	testSlhdsa	SlhDsa.AnSlhDsaLeafKeyIsRefusedWhenTheContextIsMade
slhdsa-scheme-length	src/client/context.c	return gtls_scheme_is_slhdsa(scheme) ? gtls_slhdsa_scheme_len(scheme) : 8u;	return 8u;	testSlhdsa	SlhDsaSchemes.TheSignatureLimitKeepsASchemeAtItsLength
slhdsa-cv-over-long	src/client/client.c	content, n, cv.signature, cv.signature_len);	content, n, cv.signature, gtls_scheme_is_slhdsa(cv.scheme) \&\& cv.signature_len > gtls_slhdsa_scheme_len(cv.scheme) ? gtls_slhdsa_scheme_len(cv.scheme) : cv.signature_len);	testSlhdsa	SlhDsaSchemes.AnOverLongCertificateVerifyIsRefused
slhdsa-cr12-skipped	src/client/context.c	return GTLS_ERR_INVALID; /* client auth no TLS 1.2 handshake could make */	return GTLS_OK;	testSlhdsa	SlhDsaSchemes.ATls12RequestNeedsASchemeTls12Has
mldsa-tls12-identity	src/client/context.c	  if (x->versions == GTLS_VERSION_TLS12) {\n    uint32_t kind	  if (0) {\n    uint32_t kind	testMldsa	MlDsa.ATls12OnlyContextRefusesTheSchemesAndTheIdentities
mldsa-tls12-scheme-list	src/client/context.c	(tls12_only \&\& gtls_scheme_is_tls13_only(v))) {	0) {	testMldsa	MlDsa.ATls12OnlyContextRefusesTheSchemesAndTheIdentities
mldsa-tls12-request-list	src/client/context.c	      if (!gtls_scheme_is_tls13_only((unsigned)c->accept_algs[i])) {	      if (1) {	testMldsa	MlDsa.AServersRequestUnderTls12ListsNoMlDsaScheme
mldsa-default-order	src/client/context.c	GCERT_SIG_MLDSA65, GCERT_SIG_MLDSA87, GCERT_SIG_MLDSA44,	GCERT_SIG_MLDSA44, GCERT_SIG_MLDSA87, GCERT_SIG_MLDSA65,	testMldsa	MlDsa.TheDefaultsPreferMlDsaAndOnlyWhereTls13Is
mldsa-reserve	src/client/context.c	if (msg + gtls_flight_reserve(gcert_key_kind(in->key)) > x->limits.max_output_bytes) {	if (msg + GTLS_FLIGHT_RESERVE > x->limits.max_output_bytes) {	testMldsa	MlDsa.AnIdentityNeedsTheRoomItsSignatureTakes
mldsa-cv-scheme	src/client/verify.c	    case GCERT_SIG_MLDSA44:\n    case GCERT_SIG_MLDSA65:\n	    case GCERT_SIG_MLDSA44:\n	testMldsa	MlDsa.EachKindAuthenticatesAServerOverTheStream
mldsa-chain-scheme	src/client/verify.c	return tls12 ? 0 : GCERT_SIG_MLDSA44;	return 0;	testMldsa	MlDsa.AChainOutsideSignatureAlgorithmsCertIsRefused
mtls-default-sig-algs-cert	src/client/context.c	    memcpy(c->sig_algs_cert, c->sig_algs, c->sig_alg_count * sizeof c->sig_algs[0]);\n    c->sig_alg_cert_count = c->sig_alg_count;	    c->sig_alg_cert_count = 0;	testClientauth	ClientAuthRequest.TheRequestFollowsEncryptedExtensionsWithAnEmptyContextAndTheAnchorsNames
mtls-request-on-resumption	src/server/server.c	  if (!resumed \&\& c->context->client_auth != GTLS_CLIENT_AUTH_NONE) {	  if (c->context->client_auth != GTLS_CLIENT_AUTH_NONE) {	testResumeauth	Both/ResumeAuth.AnAuthenticated*:Both/ResumeAuth.NoCertificateRequest*
mtls-message-epoch	src/client/client.c	    case GTLS_STATE_S_WAIT_FIN:\n    case GTLS_STATE_S_WAIT_CERT:\n    case GTLS_STATE_S_WAIT_CV:\n    case GTLS_STATE_WAIT_FIN12:	    case GTLS_STATE_S_WAIT_FIN:\n    case GTLS_STATE_WAIT_FIN12:	testClientauth	ClientAuth.EachKindOfClientKeyAuthenticatesOverTheMessageInterface
mtls-client-second-request	src/client/clientauth.c	  if (c->cert_requested) {\n    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246	  if (0) {\n    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246	testClientauth	ClientAnswer.ASecondRequestInTheHandshakeIsUnexpected
mtls-client-context-echo	src/client/clientauth.c	  if (cr.context_len != 0) {	  if (0) {	testClientauth	ClientAnswer.ARequestTheClientRefusesHasItsResultAndAlert
mtls-client-scheme-unoffered	src/client/clientauth.c	    if (has_u16(cr->sig_algs, cr->sig_alg_count, s) \&\& fits \&\&	    if (fits \&\&	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-pkcs1-cv	src/client/clientauth.c	        : gtls_cv_scheme_ok(s) \&\& gcert_key_scheme_fits((GCERT_SigScheme)s, id->key_kind);	        : gcert_key_scheme_fits((GCERT_SigScheme)s, id->key_kind);	testClientauth	ClientAnswer.AnRsaKeyOfferedOnlyPkcs1HasNoSchemeForACertificateVerify
mtls-client-key-fits	src/client/clientauth.c	        : gtls_cv_scheme_ok(s) \&\& gcert_key_scheme_fits((GCERT_SigScheme)s, id->key_kind);	        : gtls_cv_scheme_ok(s);	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-sig-algs-cert-ignored	src/client/clientauth.c	  const uint16_t * certs = cr->has_sig_algs_cert ? cr->sig_algs_cert : cr->sig_algs;\n  size_t cert_count = cr->has_sig_algs_cert ? cr->sig_alg_cert_count : cr->sig_alg_count;	  const uint16_t * certs = cr->sig_algs;\n  size_t cert_count = cr->sig_alg_count;	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-chain-fit	src/client/clientauth.c	      if (mapped[i] == 0 \|\| !has_u16(certs, cert_count, mapped[i])) {	      if (mapped[i] == 0 \|\| (certs == NULL \&\& cert_count == 0)) {	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-filters-ignored	src/client/clientauth.c	  if (gcert_x509_parse(id->chain, id->chain_len[0], \&leaf) == GCERT_OK \&\&\n      filters_match(cr, \&leaf)) {	  if (gcert_x509_parse(id->chain, id->chain_len[0], \&leaf) == GCERT_OK) {	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-ku-filter	src/client/clientauth.c	      if (!ku_matches(leaf, values, values_len)) {	      if (0) {	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-ku-filter-bits	src/client/clientauth.c	  return leaf->key_usage_set \&\& (leaf->key_usage \& mask) == mask;	  return leaf->key_usage_set \&\& (leaf->key_usage \& mask) != 0;	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-eku-filter	src/client/clientauth.c	      if (!eku_matches(leaf, values, values_len)) {	      if (0) {	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-eku-absent	src/client/clientauth.c	  if (!leaf->eku_set \|\| !der_whole(v, n, 0x30u, \&seq, \&len)) {	  if (!der_whole(v, n, 0x30u, \&seq, \&len)) {	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-ku-absent	src/client/clientauth.c	  return leaf->key_usage_set \&\& (leaf->key_usage \& mask) == mask;	  return (leaf->key_usage \& mask) == mask;	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-filter-oid-der	src/client/clientauth.c	    if (oid_len == sizeof ku \&\& same_public(oid, ku, sizeof ku)) {	    if ((oid_len == sizeof ku \&\& same_public(oid, ku, sizeof ku)) \|\| (oid_len == 3u \&\& same_public(oid, ku + 2, 3u))) {	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-needed-bits	src/client/clientauth.c	    if ((fit[i] \& GTLS_FIT_NEEDED) == GTLS_FIT_NEEDED \&\&	    if ((fit[i] \& GTLS_FIT_KEY) != 0 \&\&	testClientauth	ClientAnswer.AnIdentityIsSentOnlyWhenItFitsTheRequest
mtls-client-invalid-pick	src/client/clientauth.c	    if (choice >= x->identity_count \|\| (fit[choice] \& GTLS_FIT_KEY) == 0) {	    if (choice >= x->identity_count) {	testClientauth	ClientAnswer.TheCallbackSeesTheRequestAndCanChooseOrDecline
mtls-client-callback-decline	src/client/clientauth.c	    if (x->select_identity(x->select_identity_user, c, \&info, \&choice) != 1) {	    if (x->select_identity(x->select_identity_user, c, \&info, \&choice) == -1) {	testClientauth	ClientAnswer.TheCallbackSeesTheRequestAndCanChooseOrDecline
mtls-client-none-configured	src/client/clientauth.c	  if (x->identity_count == 0) {\n    c->cauth_next = GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED;	  if (0) {\n    c->cauth_next = GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED;	testClientauth	ClientAnswer.WithoutAnIdentityAnEmptyCertificateAndTheFinished
mtls-client-finished-resnapshot	src/client/client.c	    result = gtls_client_send_answer(c, now);\n    if (result != GTLS_OK) {\n      return result; /* the answer has already failed the connection */\n    }\n    result = gtls_transcript_snapshot(\&c->sec.transcript, hash, c->scratch.th);	    result = gtls_client_send_answer(c, now);\n    if (result != GTLS_OK) {\n      return result; /* the answer has already failed the connection */\n    }	testClientauth	ClientAnswer.TheChainAndACertificateVerifyUnderTheClientLabelThenTheFinished
mtls-client-answers	src/client/client.c	  if (result == GTLS_OK \&\& c->cert_requested) {\n    result = gtls_client_send_answer(c, now);	  if (0) {\n    result = gtls_client_send_answer(c, now);	testClientauth	ClientAnswer.WithoutAnIdentityAnEmptyCertificateAndTheFinished
sh13-offered-unknown-not-illegal	src/client/client.c	  if ((sh.flags \& (GTLS_SH_FLAG_UNKNOWN \| GTLS_SH_FLAGS_TLS12)) != 0 \|\|	  if ((sh.flags \& GTLS_SH_FLAGS_TLS12) != 0 \|\|	testEarly	EarlyClient.AServerHelloOrRetryEchoingEarlyDataIsAnIllegalParameter
mtls-path-order	src/client/clientauth.c	      out->path[1u + i] = 1u + c->peer_path.mid[c->peer_path.mid_count - 1u - i];	      out->path[1u + i] = 1u + c->peer_path.mid[i];	testClientauth	ClientAuth.ThePathListsTheIssuersFromTheLeafWhateverOrderTheyWereSentIn
mtls-ccs-wait-cert	src/client/stream.c	        c->state == GTLS_STATE_S_WAIT_EOED \|\| c->state == GTLS_STATE_S_WAIT_CERT \|\|\n        c->state == GTLS_STATE_S_WAIT_CV;	        c->state == GTLS_STATE_S_WAIT_EOED \|\|\n        c->state == GTLS_STATE_S_WAIT_CV;	testClientauth	ClientAuth.ACompatibilityModeClientsChangeCipherSpecIsSkippedWhileTheServerWaits
mtls-alert-key-wait-cert	src/client/stream.c	          c->state == GTLS_STATE_S_WAIT_EOED \|\| c->state == GTLS_STATE_S_WAIT_CERT \|\|\n          c->state == GTLS_STATE_S_WAIT_CV)) {	          c->state == GTLS_STATE_S_WAIT_EOED \|\|\n          c->state == GTLS_STATE_S_WAIT_CV)) {	testClientauth	ClientAuth.RequireModeRefusesAnEmptyCertificateAndTheClientLearnsItLate
mtls-request-buffer-cap	src/client/context.c	    gtls_buf_init(\&b, c->allocator, 4u + 1u + 2u + 0xffffu);	    gtls_buf_init(\&b, c->allocator, 4u + 0xffffu);	testClientauth	ClientAuthContext.TheLargestRequestTheExtensionsCanCarryIsBuilt
mtls-resumed-before-connected	src/client/clientauth.c	    memset(out, 0, sizeof *out);\n    out->resumed = c->resumed != 0;\n    return GTLS_OK;	    memset(out, 0, sizeof *out);\n    return GTLS_OK;	testClientauth	ClientAuthTickets.APeerChainBeforeTheEndOfAResumedHandshakeSaysResumed
mtls12-request-type-ec	src/client/context.c	    if (ec) {\n      types[type_count++]	    if (ec \&\& 0) {\n      types[type_count++]	testClientauth12	ClientAuth12Flight.TheRequestListsTheSchemesAndTheTypesTheyFit
mtls12-request-sent	src/server/server.c	  if (x->client_auth != GTLS_CLIENT_AUTH_NONE) {\n    result = gtls_conn_absorb(c, x->cr12_msg, x->cr12_len);	  if (0) {\n    result = gtls_conn_absorb(c, x->cr12_msg, x->cr12_len);	testClientauth12	ClientAuth12.*
mtls12-request-ends-flight	src/client/client.c	(before == GTLS_STATE_WAIT_SHD \&\& !was_cr)	(before == GTLS_STATE_WAIT_SHD \&\& (was_cr \|\| 1))	testClientauth12	ClientAuth12Client.ARequestSharesTheServerHelloDonesRecordOrHasItsOwn
mtls12-require-takes-empty	src/client/clientauth.c	    if (c->context->client_auth == GTLS_CLIENT_AUTH_REQUIRE) {\n      return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_HANDSHAKE_FAILURE	    if (0) {\n      return refuse(c, GTLS_ERR_CERT_REQUIRED, GTLS_ALERT_HANDSHAKE_FAILURE	testClientauth12	ClientAuth12.RequireModeRefusesAnEmptyCertificateWithHandshakeFailure
mtls12-leaf-kind-rules	src/client/clientauth.c	leaf.key, c->version == 0x0303u)	leaf.key, 0)	testClientauth12	ClientAuth12Flight.EveryKeyKindAndSchemeIsCheckedAgainstAnIndependentSigner
mtls12-client-outcome-not-set	src/client/clientauth.c	    (void)gsec_wipe(sig, sizeof sig);\n  }\n  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  c->cauth = c->cauth_next;\n	    (void)gsec_wipe(sig, sizeof sig);\n  }\n  if (result != GTLS_OK) {\n    return c->state == GTLS_STATE_FAILED ? result\n        : gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n	testClientauth12	ClientAuth12*
mtls12-client-second-request	src/client/clientauth.c	  if (c->cert_requested) {\n    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246	  if (0) {\n    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246	testClientauth12	ClientAuth12Client.ASecondRequestOrOneBeforeTheServerKeyExchangeIsUnexpected
mtls12-client-key-fits	src/client/clientauth.c	        ? gcert_key_scheme_fits_tls12((GCERT_SigScheme)s, id->key_kind) \&\&\n              type_listed(cr, id->key_kind)	        ? type_listed(cr, id->key_kind)	testClientauth12	ClientAuth12Client.*
mtls12-certificate-types-ignored	src/client/clientauth.c	 \&\&\n              type_listed(cr, id->key_kind)		testClientauth12	ClientAuth12Client.AKeyWhoseTypeIsNotInCertificateTypesIsNotSent
mtls12-client-scheme-unlisted	src/client/clientauth.c	    if (has_u16(cr->sig_algs, cr->sig_alg_count, s) \&\& fits \&\&	    if (fits \&\&	testClientauth12	ClientAuth12Client.EveryKeyKindSignsWhatAnIndependentServerChecks
mtls12-client-chain-fit	src/client/clientauth.c	      if (mapped[i] == 0 \|\| !has_u16(certs, cert_count, mapped[i])) {	      if (mapped[i] == 0 \|\| (certs == NULL \&\& cert_count == 0)) {	testClientauth12	ClientAuth12Client.AChainSignedOutsideTheListIsNotSent
mtls12-chain-schemes-of-12	src/client/clientauth.c	cr->tls12 ? id->schemes12 : id->schemes13	id->schemes13	testClientauth12	ClientAuth12Client.AChainSignatureIsReadAsTls12NamesIt
mtls12-server-session-hash	src/client/clientauth.c	  result = gtls_conn_absorb(c, msg, msg_len);\n  if (result != GTLS_OK) {\n    return result; /* the connection has been failed */\n  }\n  /* The ClientKeyExchange comes next	  result = gtls_raw_transcript_append(\&c->raw, msg, msg_len);\n  if (result != GTLS_OK) {\n    return result; /* the connection has been failed */\n  }\n  /* The ClientKeyExchange comes next	testClientauth12	ClientAuth12Flight.EveryKeyKindAndSchemeIsCheckedAgainstAnIndependentSigner
mtls12-server-session-hash-empty	src/client/clientauth.c	    result = gtls_conn_absorb(c, msg, msg_len);\n    if (result != GTLS_OK) {\n      return result; /* the connection has been failed */\n    }\n    gtls_conn_raw_drop(c); /* nothing	    result = GTLS_OK;\n    if (result != GTLS_OK) {\n      return result; /* the connection has been failed */\n    }\n    gtls_conn_raw_drop(c); /* nothing	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-client-session-hash	src/client/clientauth.c	  result = gtls_conn_absorb(c, m.data, m.len);\n  if (result == GTLS_OK) {\n    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, m.data, m.len);\n  }\n  gtls_buf_free(\&m);\n  return result; /* either	  result = gtls_raw_transcript_append(\&c->raw, m.data, m.len);\n  if (result == GTLS_OK) {\n    result = gtls_conn_queue(c, GTLS_EPOCH_INITIAL, m.data, m.len);\n  }\n  gtls_buf_free(\&m);\n  return result; /* either	testClientauth12	ClientAuth12Client.*
mtls12-server-cv-bytes-without-request	src/server/server.c	    result = gtls_conn_absorb(c, x->cr12_msg, x->cr12_len);	    result = gtls_transcript_update(\&c->sec.transcript, x->cr12_msg, x->cr12_len);	testClientauth12	ClientAuth12Flight.EveryKeyKindAndSchemeIsCheckedAgainstAnIndependentSigner
mtls12-client-cv-bytes-without-request	src/client/clientauth.c	  result = gtls_conn_absorb(c, msg, msg_len);\n  if (result != GTLS_OK) {\n    return result; /* the connection has been failed */\n  }\n  c->cert_requested = 1;	  result = gtls_transcript_update(\&c->sec.transcript, msg, msg_len);\n  if (result != GTLS_OK) {\n    return result; /* the connection has been failed */\n  }\n  c->cert_requested = 1;	testClientauth12	ClientAuth12Client.EveryKeyKindSignsWhatAnIndependentServerChecks
mtls12-cv-scheme-unlisted	src/client/clientauth.c	  if (!listed(x->accept_algs, x->accept_alg_count, cv.scheme) \|\|\n      gcert_x509_parse(c->leaf, c->leaf_len, \&leaf) != GCERT_OK \|\|\n      !gcert_key_scheme_fits_tls12	  (void)x;\n  if (gcert_x509_parse(c->leaf, c->leaf_len, \&leaf) != GCERT_OK \|\|\n      !gcert_key_scheme_fits_tls12	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-cv-scheme-fit	src/client/clientauth.c	 \|\|\n      !gcert_key_scheme_fits_tls12((GCERT_SigScheme)cv.scheme, leaf.key)) {\n    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);	) {\n    return refuse(c, GTLS_ERR_PROTOCOL, GTLS_ALERT_ILLEGAL_PARAMETER);	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-cv-signature	src/client/clientauth.c	if (verdict != GCERT_OK) {\n    return refuse(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  result = gtls_conn_absorb(c, msg, msg_len);	if (verdict != GCERT_OK \&\& 0) {\n    return refuse(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  result = gtls_conn_absorb(c, msg, msg_len);	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-cv-without-certificate	src/server/server.c	c->cert_requested \&\& c->peer != NULL ? GTLS_STATE_S_WAIT_CV12	c->cert_requested ? GTLS_STATE_S_WAIT_CV12	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-cv-required	src/server/server.c	c->cert_requested \&\& c->peer != NULL ? GTLS_STATE_S_WAIT_CV12\n                                                  : GTLS_STATE_S_WAIT_CCS12;	GTLS_STATE_S_WAIT_CCS12;	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-certificate-first	src/server/server.c	  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT12 : GTLS_STATE_S_WAIT_CKE;	  c->state = GTLS_STATE_S_WAIT_CKE;	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-wait-cert-type	src/server/server.c	    case GTLS_STATE_S_WAIT_CERT12:\n      if (type != GTLS_HS_CERTIFICATE) {	    case GTLS_STATE_S_WAIT_CERT12:\n      if (0) {	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-server-policy	src/server/server.c	  result = gtls_server_finish_client_auth(c, now, GTLS_REV_SERVER12);\n  if (result != GTLS_OK \|\| gtls_conn_suspended(c)) {\n    return result;\n  }\n  return server12_after_check(c, now);	  return server12_after_check(c, now);	testClientauth12	ClientAuth12Refused.TheServersPolicyRunsAfterTheClientsFinishedAndARefusedChainKeepsItsPath
mtls12-buffer-unwiped	src/client/client.c	  gtls_raw_transcript_end(\&c->raw); /* wipes the bytes before it frees them */	  gcu_allocator_free(c->raw.buf.allocator, c->raw.buf.data);\n  memset(\&c->raw, 0, sizeof c->raw);	testClientauth12	ClientAuth12Buffer.TheSignedBytesAreWipedWhenDropped
mtls12-buffer-kept-on-13	src/client/client.c	   * CertificateVerify will be made, so the bytes kept for one go. */\n  gtls_conn_raw_drop(c);	   * CertificateVerify will be made, so the bytes kept for one go. */	testClientauth12	ClientAuth12Buffer.TheClientHoldsTheBytesOnlyWhileItMayStillSign
mtls12-buffer-kept-resumed	src/client/client.c	  if (c->resumed) {\n    gtls_conn_raw_drop(c);	  if (0) {\n    gtls_conn_raw_drop(c);	testClientauth12	ClientAuth12Buffer.AResumedHandshakeDropsTheBytesAtTheServerHello
mtls12-buffer-kept-no-request	src/client/client.c	  if (!c->cert_requested) {\n    gtls_conn_raw_drop(c);	  if (0) {\n    gtls_conn_raw_drop(c);	testClientauth12	ClientAuth12Buffer.TheClientHoldsTheBytesOnlyWhileItMayStillSign
mtls12-buffer-kept-declined	src/client/clientauth.c	  if (result == GTLS_OK \&\& c->cauth_next != GTLS_CLIENT_AUTH_AUTHENTICATED) {\n    gtls_conn_raw_drop(c);	  if (0) {\n    gtls_conn_raw_drop(c);	testClientauth12	ClientAuth12Buffer.TheClientHoldsTheBytesOnlyWhileItMayStillSign
mtls12-buffer-kept-after-signing	src/client/clientauth.c	      c->raw.buf.len, sig, GCERT_SIG_MAX, \&sig_len);\n  gtls_conn_raw_drop(c);	      c->raw.buf.len, sig, GCERT_SIG_MAX, \&sig_len);	testClientauth12	ClientAuth12Buffer.TheClientHoldsTheBytesOnlyWhileItMayStillSign
mtls12-buffer-kept-after-verify	src/client/clientauth.c	      c->raw.buf.data, c->raw.buf.len, cv.signature, cv.signature_len);\n  gtls_conn_raw_drop(c);	      c->raw.buf.data, c->raw.buf.len, cv.signature, cv.signature_len);	testClientauth12	ClientAuth12Buffer.TheServerHoldsTheBytesOnlyWhileItMayStillCheck
mtls12-buffer-kept-empty	src/client/clientauth.c	    gtls_conn_raw_drop(c); /* nothing will be signed over it */		testClientauth12	ClientAuth12Buffer.TheServerHoldsTheBytesOnlyWhileItMayStillCheck
mtls12-buffer-kept-on-failure	src/client/client.c	    wipe_secrets(c);\n    gtls_conn_raw_drop(c);	    wipe_secrets(c);	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
mtls12-server-buffer-unasked	src/server/server.c	  if (x->client_auth != GTLS_CLIENT_AUTH_NONE) {\n    result = gtls_conn_raw_start(c, msg, msg_len);	  if (1) {\n    result = gtls_conn_raw_start(c, msg, msg_len);	testClientauth12	ClientAuth12Buffer.TheServerHoldsTheBytesOnlyWhileItMayStillCheck
mtls12-client-buffer-unneeded	src/client/client.c	  if (c->context->identity_count != 0 \&\& (c->context->versions \& GTLS_VERSION_TLS12) != 0) {	  if ((c->context->versions \& GTLS_VERSION_TLS12) != 0) {	testClientauth12	ClientAuth12Buffer.TheClientHoldsTheBytesOnlyWhileItMayStillSign
mtls-peer-chain-after-failure	src/client/clientauth.c	    gtls_conn_fill_peer_chain(c, out);\n    return GTLS_OK;\n  }\n  if ((c->state != GTLS_STATE_CONNECTED \&\& !gtls_conn_identity_known(c)) \|\|	    return GTLS_ERR_FAILED;\n  }\n  if ((c->state != GTLS_STATE_CONNECTED \&\& !gtls_conn_identity_known(c)) \|\|	testClientauth12	ClientAuth12Refused.*
mtls-peer-path-only-when-passed	src/client/clientauth.c	    pathed = result == GTLS_OK;\n	    pathed = result == GTLS_OK;\n    c->peer_has_path = pathed;\n	testClientauth12	ClientAuth12Refused.AKeyOfAKindTheServerCannotVerifyIsRefusedWithNoPath
mtls12-negotiated-wait-cert	src/client/client.c	    case GTLS_STATE_S_WAIT_CERT12:\n    case GTLS_STATE_S_WAIT_CV12:\n      return 1;	      return 1;	testClientauth12	ClientAuth12Buffer.TheServerHoldsTheBytesOnlyWhileItMayStillCheck
mtls12-identity-wait-cert	src/server/server.c	c->state != GTLS_STATE_S_WAIT_FIN12 \&\& c->state != GTLS_STATE_S_WAIT_CERT12 \&\&\n      c->state != GTLS_STATE_S_WAIT_CV12 \&\& 	c->state != GTLS_STATE_S_WAIT_FIN12 \&\& 	testClientauth12	ClientAuth12Buffer.TheServerHoldsTheBytesOnlyWhileItMayStillCheck
mtls12-empty-authorities-reported	src/client/clientauth.c	cr->has_authorities \&\& cr->authorities_len != 0 ? cr->authorities	cr->has_authorities ? cr->authorities	testClientauth12	ClientAuth12Client.TheCallbackSeesTheTypesAndNoListOrFiltersOf13
mtls12-policy-before-certificate	src/client/client.c	  result = gtls_conn_run_peer_policy(c);\n  if (result == GTLS_OK) {\n    result = gtls_client_send_certificate12(c);\n  }	  result = gtls_client_send_certificate12(c);\n  if (result == GTLS_OK) {\n    result = gtls_conn_run_peer_policy(c);\n  }	testClientauth12	ClientAuth12Refused.TheClientsPolicyRefusesBeforeItsCertificateGoesOut
fuzz12-server-cv-signature	src/client/clientauth.c	if (verdict != GCERT_OK) {\n    return refuse(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  result = gtls_conn_absorb(c, msg, msg_len);	if (verdict != GCERT_OK \&\& 0) {\n    return refuse(c, GTLS_ERR_SIGNATURE, GTLS_ALERT_DECRYPT_ERROR);\n  }\n  result = gtls_conn_absorb(c, msg, msg_len);	testFuzzseeds12	FuzzSeeds12.*
fuzz12-server-asks-for-certificate	src/server/server.c	  c->state = c->cert_requested ? GTLS_STATE_S_WAIT_CERT12 : GTLS_STATE_S_WAIT_CKE;	  c->state = GTLS_STATE_S_WAIT_CKE;	testFuzzseeds	FuzzSeeds.EachHarnessAloneReachesItsOwnRolesStates
fuzz12-client-second-request	src/client/clientauth.c	  if (c->cert_requested) {\n    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246	  if (0) {\n    /* One request in a handshake: RFC 8446 section 4.3.2, and RFC 5246	testFuzzseeds12	FuzzSeeds12.*
mtls-resume-require-resumes-unauthenticated	src/client/clientauth.c	    return x->client_auth != GTLS_CLIENT_AUTH_REQUIRE;	    return 1;	testResumeauth	Both/ResumeAuth.ATicketWithoutAnIdentity*
mtls-resume-expired-identity-resumed	src/client/clientauth.c	  if (now > t->not_after \|\|\n      gsec_equal(t->fingerprint	  if (0 \|\|\n      gsec_equal(t->fingerprint	testResumeauth	Both/ResumeAuth.ResumptionEndsAtTheEarliest*
mtls-resume-not-after-inclusive	src/client/clientauth.c	  if (now > t->not_after \|\|\n      gsec_equal(t->fingerprint	  if (now >= t->not_after \|\|\n      gsec_equal(t->fingerprint	testResumeauth	Both/ResumeAuth.ResumptionEndsAtTheEarliest*
mtls-resume-fingerprint-ignored	src/client/clientauth.c	  if (now > t->not_after \|\|\n      gsec_equal(t->fingerprint, x->cauth_fp, sizeof x->cauth_fp) != GSEC_OK) {	  if (now > t->not_after) {	testResumeauth	Both/ResumeAuth.AChangedClientAuthentication*
mtls-resume-fingerprint-anchor-bytes	src/client/context.c	    if (result == GTLS_OK) {\n      result = gtls_from_gsec(gsec_sha256_update(\&h, der, der_len));\n    }		testResumeauth	Both/ResumeAuth.AChangedClientAuthentication*
mtls-resume-fingerprint-sig-algs	src/client/context.c	    result = fp_schemes(\&h, c->sig_algs, c->sig_alg_count);	    result = GTLS_OK;	testResumeauth	Both/ResumeAuth.AChangedClientAuthentication*
mtls-resume-fingerprint-sig-algs-cert	src/client/context.c	    result = fp_schemes(\&h, c->sig_algs_cert, c->sig_alg_cert_count);	    result = GTLS_OK;	testResumeauth	Both/ResumeAuth.AChangedClientAuthentication*
mtls-resume-fingerprint-policy-bytes	src/client/context.c	      result = gtls_from_gsec(gsec_sha256_update(\&h, c->policy_ptr[i], c->policy_len[i]));	      result = GTLS_OK;	testResumeauth	Both/ResumeAuth.AChangedClientAuthentication*
mtls-resume-leaf-expiry-ignored	src/client/clientauth.c	  least = x.not_after;\n  for (i = 0; i < path->mid_count; i++) {	  least = INT64_MAX;\n  for (i = 0; i < path->mid_count; i++) {	testResumeauth	Both/ResumeAuth.ResumptionEndsAtTheEarliest*
mtls-resume-intermediate-expiry-ignored	src/client/clientauth.c	    if (x.not_after < least) {\n      least = x.not_after;\n    }		testResumeauth	Both/ResumeAuth.ResumptionEndsAtTheEarliest*
mtls-resume-anchor-expiry-ignored	src/client/clientauth.c	  if (x.not_after < least) {\n    least = x.not_after;\n  }\n  *out = least;	  *out = least;	testResumeauth	Both/ResumeAuth.ResumptionEndsAtTheEarliest*
mtls-resume-identity-dropped-13	src/server/server.c	  c->resumed = 1;\n  result = gtls_server_resume_identity(c, \&r->plain);	  c->resumed = 1;\n  result = GTLS_OK;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-identity-dropped-12	src/server/server.c	    result = gtls_server_resume_identity(c, \&c->scratch.opened);\n    if (result == GTLS_OK) {	    result = GTLS_OK;\n    if (result == GTLS_OK) {	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-identity-leaf-not-kept	src/client/clientauth.c	  c->peer_len[0] = t->leaf_len;\n  c->peer_count = 1;	  c->peer_len[0] = t->leaf_len;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-policy-not-rerun-13	src/server/server.c	  if (result == GTLS_OK) {\n    result = gtls_conn_run_peer_policy(c);	  if (result == GTLS_OK) {\n    result = GTLS_OK;	testResumeauth	Both/ResumeAuth.APolicyThatRefuses*
mtls-resume-policy-not-rerun-12	src/server/server.c	      result = gtls_conn_run_peer_policy(c);\n      if (result != GTLS_OK) {\n        c->cauth = GTLS_CLIENT_AUTH_REFUSED;\n        return result;\n      }\n      c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;	      c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;	testResumeauth	Both/ResumeAuth.APolicyThatRefuses*
mtls-resume-resumed-status-12	src/server/server.c	      c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;\n    }\n    c->state = GTLS_STATE_CONNECTED;	    }\n    c->state = GTLS_STATE_CONNECTED;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-policy-set-not-sealed	src/server/server.c	  p->policies = c->peer_policies;\n  p->leaf = c->leaf;	  p->leaf = c->leaf;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-policy-set-not-installed	src/client/clientauth.c	  c->peer_policies = t->policies;\n  c->peer_from_ticket = 1;	  c->peer_from_ticket = 1;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-policy-set-not-reported	src/client/clientauth.c	     * path was valid for when the ticket was sealed. */\n    out->policies = c->peer_policies;	     * path was valid for when the ticket was sealed. */	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-early-attributed-to-no-one	src/client/clientauth.c	  return c->role == GTLS_ROLE_SERVER \&\& c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED;	  return c->role == GTLS_ROLE_SERVER \&\& c->state == GTLS_STATE_CONNECTED \&\&\n      c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED;	testResumeauth	ResumeAuthEarly.EarlyDataIsAttributed*
mtls-resume-early-before-status	src/server/server.c	  if (result == GTLS_OK) {\n    c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;\n  }\n  return result;	  return result;	testResumeauth	ResumeAuthEarly.EarlyDataIsAttributed*
mtls-resume-oversize-ticket-issued	src/server/server.c	  if (need > c->limits.max_ticket_bytes) {\n    return GTLS_ERR_LIMIT;\n  }		testResumeauth	Both/ResumeAuth.AnIdentityTicketOver*
mtls-resume-withheld-not-reported-13	src/server/server.c	    if (withheld) {\n      /* Every ticket of this connection is as long: none is sent. */\n      c->ticket_withheld = 1;	    if (withheld) {\n      /* Every ticket of this connection is as long: none is sent. */	testResumeauth	Both/ResumeAuth.AnIdentityTicketOver*
mtls-resume-withheld-past-wire-leaks	src/server/server.c	      withheld = result == GTLS_ERR_LIMIT;	      if (result == GTLS_ERR_LIMIT) {\n        c->ticket_withheld = 1;\n        return GTLS_OK;\n      }	testResumeauth	ResumeAuthIssue.*
mtls-resume-pathless-identity-sealed	src/server/server.c	  if ((!c->peer_not_after_known \&\& !c->peer_from_ticket) \|\| c->leaf == NULL) {\n    return 0;\n  }		testResumeauth	Both/ResumeAuth.AnIdentityWithoutAPath*
mtls-resume-pathless-withheld-not-reported	src/server/server.c	  if (!ticket_identity(c, p)) {\n      c->ticket_withheld = 1;\n      return GTLS_OK;	  if (!ticket_identity(c, p)) {\n      return GTLS_OK;	testResumeauth	Both/ResumeAuth.AnIdentityWithoutAPath*
mtls-resume-client-offers-identity-it-lacks	src/session/session.c	    if (!found) {\n      return GTLS_ERR_INVALID;\n    }		testResumeauth	Both/ResumeAuth.AClientOffers*:Both/ResumeAuth.ASessionBlob*
mtls-resume-client-resumed-unauthenticated	src/client/client.c	    c->cauth = GTLS_CLIENT_AUTH_AUTHENTICATED;\n    c->cauth_identity = c->offer_identity;	    c->cauth_identity = c->offer_identity;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-client-resumed-index	src/client/client.c	    c->cauth_identity = c->offer_identity;	    c->cauth_identity = 0;	testResumeauth	Both/ResumeAuth.AClientOffers*
mtls-resume-session-forgets-identity	src/client/client.c	  s->client_auth = 1;\n  return 1;	  return 1;	testResumeauth	Both/ResumeAuth.AnAuthenticated*
mtls-resume-state-flags-unknown	src/session/ticket.c	  if ((flags \& ~(GTLS_TICKET_POLICY_ANY \| GTLS_TICKET_POLICY_EXPLICIT)) != 0 \|\|	  if (0 \|\|	testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-state-policy-count	src/session/ticket.c	      t->policies.count > GCERT_X509_POLICY_SET_MAX \|\|		testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-state-any-with-policies	src/session/ticket.c	      ((flags \& GTLS_TICKET_POLICY_ANY) != 0 \&\& t->policies.count != 0)) {	      0) {	testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-state-empty-policy	src/session/ticket.c	    if (len == 0 \|\| n - at < len) {	    if (n - at < len) {	testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-state-policy-past-end	src/session/ticket.c	    if (len == 0 \|\| n - at < len) {	    if (len == 0) {	testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-state-policy-length-past-end	src/session/ticket.c	    if (n - at < 2u) {\n      return GTLS_ERR_MISMATCH;\n    }		testTicket	TicketIdentity.AStateLongerThanTheWorkArea*	valgrind
mtls-resume-state-no-leaf	src/session/ticket.c	  if (n == at) {\n    return GTLS_ERR_MISMATCH;\n  }		testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-state-identity-short	src/session/ticket.c	  if (at > n \|\| n - at < GTLS_TICKET_ID_FIXED) {\n    return GTLS_ERR_MISMATCH;\n  }		testTicket	TicketIdentity.AnAuthenticIdentityState*
mtls-resume-seal-identity-checked	src/session/ticket.c	  if (p->identity \&\& !identity_ok(p)) {\n    return GTLS_ERR_INVALID;\n  }		testTicket	TicketIdentity.SealingRefuses*
mtls-resume-seal-wire-bound	src/session/ticket.c	  if (cap < total \|\| total > GTLS_TICKET_WIRE_MAX) {	  if (cap < total) {	testTicket	TicketIdentity.SealingRefuses*
mtls-resume-open-heap-block	src/session/ticket.c	  if (n <= GTLS_TICKET_PLAIN_MAX) {\n    plain = w->plain;\n  } else {	  if (n <= GTLS_TICKET_PLAIN_MAX + 256u) {\n    plain = w->plain;\n  } else {	testTicket	TicketIdentity.OpeningFailsCleanly*
mtls-resume-state-id13-written	src/session/ticket.c	    plain[n++] = (unsigned char)(p->identity\n            ? (p->rev	    plain[n++] = (unsigned char)(0\n            ? (p->rev	testTicket	TicketIdentity.*
mtls-resume-state-id12-written	src/session/ticket.c	    plain[n++] = (unsigned char)(!p->identity ? GTLS_TICKET_STATE_VERSION_TLS12	    plain[n++] = (unsigned char)(1 ? GTLS_TICKET_STATE_VERSION_TLS12	testTicket	TicketIdentity.*
mtls-resume-opened-release-13	src/server/server.c	   * out (an identity the connection took is no longer r's). */\n  gtls_ticket_plain_release(c->allocator, \&r->plain);	   * out (an identity the connection took is no longer r's). */	testResumeauth	ResumeAuthAlloc.*
mtls-resume-opened-release-12	src/server/server.c	  gtls_ticket_plain_release(c->allocator, \&c->scratch.opened);\n  (void)gsec_wipe(\&c->scratch.opened, sizeof c->scratch.opened);\n  (void)gsec_wipe(\&c->scratch.keys12	  (void)gsec_wipe(\&c->scratch.opened, sizeof c->scratch.opened);\n  (void)gsec_wipe(\&c->scratch.keys12	testResumeauth	ResumeAuthAlloc.*
mtls-resume-open-block-freed	src/session/ticket.c	    (void)gsec_wipe(big, n);\n    gcu_allocator_free(allocator, big);	    (void)gsec_wipe(big, n);	testTicket	TicketIdentity.OpeningFailsCleanly*
mtls-resume-open-block-wiped	src/session/ticket.c	    (void)gsec_wipe(big, n);\n    gcu_allocator_free(allocator, big);	    gcu_allocator_free(allocator, big);	testTicket	TicketIdentity.OpeningFailsCleanly*
mtls-pha-client-handshake-generation-key	src/client/stream.c	const unsigned char * now = c->wr_epoch == GTLS_EPOCH_APPLICATION ? c->sec.wr_secret	const unsigned char * now = 0 ? c->sec.wr_secret	testPha	Pha.TheClientsFinishedIsTheRfcs
mtls-pha-client-queued-key-update-ignored	src/client/stream.c	for (i = 0; i < c->ku_queued \&\& result == GTLS_OK; i++) {	for (i = 0; i < c->ku_queued \&\& result == GTLS_OK \&\& 0; i++) {	testPha	Pha.TheClientsFinishedIsTheRfcs
mtls-pha-server-handshake-generation-key	src/client/clientauth.c	result = gtls_finished_check(hash, c->sec.rd_secret, c->scratch.th, got, hlen,	result = gtls_finished_check(hash, c->sec.schedule.c_ap, c->scratch.th, got, hlen,	testPha	Pha.TheServerChecksTheFinishedTheRfcsWay
mtls-pha-client-transcript-without-request	src/client/clientauth.c	  result = gtls_transcript_update(\&c->sec.pha_transcript, msg, msg_len);	  result = ((void)msg, (void)msg_len, GTLS_OK);	testPha	Pha.TheClientsFinishedIsTheRfcs
mtls-pha-server-transcript-without-request	src/client/clientauth.c	    result = gtls_transcript_update(\&c->sec.pha_transcript, m.data, m.len);	    result = GTLS_OK;	testPha	Pha.TheServerChecksTheFinishedTheRfcsWay
mtls-pha-context-mismatch-accepted	src/client/clientauth.c	  if (cert.context_len != ctx_len \|\|\n      (ctx_len != 0 \&\& gsec_equal(cert.context, ctx, ctx_len) != GSEC_OK)) {	  if ((void)ctx, (void)ctx_len, 0) {	testPha	Pha.AContextThatIsNotTheRequests
mtls-pha-context-length-only	src/client/clientauth.c	(ctx_len != 0 \&\& gsec_equal(cert.context, ctx, ctx_len) != GSEC_OK)) {	((void)ctx, 0)) {	testPha	Pha.AContextThatIsNotTheRequests
mtls-pha-server-h2-allowed	src/client/clientauth.c	  if (gtls_conn_alpn_is_h2(c)) {\n    return GTLS_ERR_UNSUPPORTED;	  if (0) {\n    return GTLS_ERR_UNSUPPORTED;	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-client-h2-answered	src/client/clientauth.c	  if (gtls_conn_alpn_is_h2(c)) {\n    return gtls_conn_unexpected(c);	  if (0) {\n    return gtls_conn_unexpected(c);	testPha	Pha.WhenAClientMayNotAnswer
mtls-pha-h2-prefix-matches	src/client/clientauth.c	return c->alpn_selected_len == 2u \&\&	return c->alpn_selected_len >= 2u \&\&	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-client-answers-unoffered	src/client/clientauth.c	  if (!c->pha_offered \|\| c->mode != GTLS_MODE_STREAM) {	  if (c->mode != GTLS_MODE_STREAM) {	testPha	Pha.WhenAClientMayNotAnswer
mtls-pha-client-offer-dropped	src/client/client.c	  p.post_handshake_auth = c->context->post_handshake_auth;	  p.post_handshake_auth = 0;	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-server-offer-unread	src/server/server.c	    o->pha = 1;	    o->pha = 0;	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-server-offer-assumed	src/server/server.c	  c->pha_offered = o->pha;	  c->pha_offered = 1;	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-server-unoffered-asks	src/client/clientauth.c	  if (!c->pha_offered) {\n    return GTLS_ERR_UNSUPPORTED;	  if (0) {\n    return GTLS_ERR_UNSUPPORTED;	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-client-message-interface-answers	src/client/clientauth.c	  if (!c->pha_offered \|\| c->mode != GTLS_MODE_STREAM) {	  if (!c->pha_offered) {	testPha	Pha.AMessageInterfaceClientRefusesARequest
mtls-pha-request-message-interface	src/client/clientauth.c	  if (c->role != GTLS_ROLE_SERVER \|\| c->mode != GTLS_MODE_STREAM \|\|	  if (c->role != GTLS_ROLE_SERVER \|\|	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-request-tls12	src/client/clientauth.c	c->state != GTLS_STATE_CONNECTED \|\| c->version != 0x0304u \|\| !x->post_handshake_auth \|\|	c->state != GTLS_STATE_CONNECTED \|\| !x->post_handshake_auth \|\|	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-request-without-flag	src/client/clientauth.c	c->version != 0x0304u \|\| !x->post_handshake_auth \|\|	c->version != 0x0304u \|\|	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-request-mode-none	src/client/clientauth.c	      (mode != GTLS_CLIENT_AUTH_REQUEST \&\& mode != GTLS_CLIENT_AUTH_REQUIRE) \|\|	      0 \|\|	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-two-outstanding	src/client/clientauth.c	      c->pha_state != GTLS_PHA_NONE \|\| c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED) {	      c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED) {	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-second-identity	src/client/clientauth.c	      c->pha_state != GTLS_PHA_NONE \|\| c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED) {	      c->pha_state != GTLS_PHA_NONE) {	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-request-after-close	src/client/clientauth.c	  if (c->local_closed \|\| c->peer_closed) {\n    return GTLS_ERR_CLOSED;\n  }\n  /* Only a client	  if (0) {\n    return GTLS_ERR_CLOSED;\n  }\n  /* Only a client	testPha	Pha.WhenAServerMayNotAsk
mtls-pha-server-limit	src/client/clientauth.c	  if (c->pha_count >= c->limits.max_post_handshake_auth) {\n    return GTLS_ERR_LIMIT;	  if (0) {\n    return GTLS_ERR_LIMIT;	testPha	Pha.TheServersLimit
mtls-pha-server-count	src/client/clientauth.c	  c->pha_count++;\n  c->cauth = GTLS_CLIENT_AUTH_PENDING;	  c->cauth = GTLS_CLIENT_AUTH_PENDING;	testPha	Pha.TheServersLimit
mtls-pha-pending-unreported	src/client/clientauth.c	  c->pha_count++;\n  c->cauth = GTLS_CLIENT_AUTH_PENDING;	  c->pha_count++;	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-output-room	src/client/clientauth.c	  if (c->out[GTLS_EPOCH_APPLICATION].len + x->pha_cr_len + GTLS_PHA_CONTEXT_LEN >\n      c->out[GTLS_EPOCH_APPLICATION].max) {	  if (0) {	testPha	Pha.NoRoomInTheOutput
mtls-pha-client-limit	src/client/clientauth.c	  if (c->pha_count >= c->limits.max_post_handshake_auth) {\n    return gtls_conn_fail(c, GTLS_ERR_LIMIT,	  if (0) {\n    return gtls_conn_fail(c, GTLS_ERR_LIMIT,	testPha	Pha.TheClientsLimit
mtls-pha-client-count	src/client/clientauth.c	  c->pha_count++;\n  if (c->local_closed) {	  if (c->local_closed) {	testPha	Pha.TheClientsLimit
mtls-pha-client-answers-after-close	src/client/clientauth.c	  if (c->local_closed) {\n    /* This end has said its last	  if (0) {\n    /* This end has said its last	testPha	Pha.ARequestAfterTheClientClosed
mtls-pha-client-transcript-kept	src/client/clientauth.c	  result = send_pha_answer(c, msg, msg_len, \&cr, sig, now);\n  gtls_transcript_wipe(\&c->sec.pha_transcript);	  result = send_pha_answer(c, msg, msg_len, \&cr, sig, now);	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-data-inside-answer	src/client/stream.c	  if (gtls_conn_pha_answer_open(c)) {\n    return gtls_conn_unexpected(c);\n  }\n  if (pt_len == 0) {	  if (pt_len == 0) {	testPha	Pha.NothingBetweenTheAnswersMessages
mtls-pha-handshake-inside-answer	src/client/client.c	      (gtls_conn_pha_answer_open(c) \|\|\n          (c->pha_state	      (0 \|\|\n          (c->pha_state	testPha	Pha.NothingBetweenTheAnswersMessages
mtls-pha-answer-closes-at-cv	src/client/clientauth.c	(c->pha_state == GTLS_PHA_WAIT_CV \|\| c->pha_state == GTLS_PHA_WAIT_FIN);	c->pha_state == GTLS_PHA_WAIT_CV;	testPha	Pha.NothingBetweenTheAnswersMessages
mtls-pha-cv-skipped	src/client/clientauth.c	      c->pha_state = empty ? GTLS_PHA_WAIT_FIN : GTLS_PHA_WAIT_CV;	      c->pha_state = GTLS_PHA_WAIT_FIN;	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-finished-unchecked	src/client/clientauth.c	    result = gtls_finished_check(hash, c->sec.rd_secret, c->scratch.th, got, hlen,\n        \&c->scratch.mac);	    result = GTLS_OK;	testPha	Pha.ABadSignatureOrFinished
mtls-pha-policy-skipped	src/client/clientauth.c	  if (c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED) {\n    result = gtls_conn_run_peer_policy(c);	  if (0) {\n    result = gtls_conn_run_peer_policy(c);	testPha	Pha.ThePolicyRefuses
mtls-pha-server-transcript-kept	src/client/clientauth.c	  gtls_transcript_wipe(\&c->sec.pha_transcript);\n  if (c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED) {	  if (c->cauth_next == GTLS_CLIENT_AUTH_AUTHENTICATED) {	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-no-tickets-after	src/client/clientauth.c	  if (c->cauth == GTLS_CLIENT_AUTH_AUTHENTICATED \&\& !c->local_closed) {\n    return gtls_server_issue_tickets(c, now);	  if (0) {\n    return gtls_server_issue_tickets(c, now);	testPha	Pha.TicketsAfterTheAnswerCarryTheIdentity
mtls-pha-nonce-repeats	src/server/server.c	    c->tickets_issued++;\n  }\n  return GTLS_OK;	  }\n  return GTLS_OK;	testPha	Pha.TicketsAfterTheAnswerCarryTheIdentity
mtls-pha-nonce-one-byte	src/server/server.c	size_t nonce_len = c->tickets_issued < 256u ? 1u : 2u;	size_t nonce_len = 1u;	testPha	Pha.TicketsAfterTheAnswerCarryTheIdentity
mtls-pha-leaf-shown-mid-answer	src/client/client.c	  if ((c->state != GTLS_STATE_CONNECTED \&\& !gtls_conn_identity_known(c)) \|\|\n      gtls_conn_pha_unreported(c)) {\n    /* ... and a chain	  if ((c->state != GTLS_STATE_CONNECTED \&\& !gtls_conn_identity_known(c))) {\n    /* ... and a chain	testPha	Pha.TheAccessorsWaitForTheWholeAnswer
mtls-pha-chain-shown-mid-answer	src/client/clientauth.c	  if ((c->state != GTLS_STATE_CONNECTED \&\& !gtls_conn_identity_known(c)) \|\|\n      gtls_conn_pha_unreported(c)) {\n    /* Nothing yet;	  if ((c->state != GTLS_STATE_CONNECTED \&\& !gtls_conn_identity_known(c))) {\n    /* Nothing yet;	testPha	Pha.TheAccessorsWaitForTheWholeAnswer
mtls-pha-chain-not-marked	src/client/clientauth.c	      c->peer_post_handshake = 1;	      (void)0;	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-chain-reported-resumed	src/client/clientauth.c	  out->resumed = c->resumed != 0 \&\& !pha;	  out->resumed = c->resumed != 0;	testPha	Pha.AResumedConnectionAuthenticatesAfterwards
mtls-pha-flag-without-tls13	src/client/context.c	  if (config->post_handshake_auth \&\&\n      ((config->versions \& GTLS_VERSION_TLS13) == 0 \|\| config->omit_end_of_early_data)) {	  if (config->post_handshake_auth \&\&\n      (config->omit_end_of_early_data)) {	testPha	PhaConfig.TheFlagNeedsTls13AndIsRefusedUnderQuic
mtls-pha-flag-under-quic	src/client/context.c	((config->versions \& GTLS_VERSION_TLS13) == 0 \|\| config->omit_end_of_early_data)) {	((config->versions \& GTLS_VERSION_TLS13) == 0)) {	testPha	PhaConfig.TheFlagNeedsTls13AndIsRefusedUnderQuic
mtls-pha-flag-not-client-auth	src/client/context.c	    if (config->client_auth == GTLS_CLIENT_AUTH_NONE \&\& !config->post_handshake_auth) {	    if (config->client_auth == GTLS_CLIENT_AUTH_NONE) {	testPha	PhaConfig.AServerFlagIsAClientAuthSetting
mtls-pha-flag-checks-no-clients	src/client/context.c	(x->client_auth != GTLS_CLIENT_AUTH_NONE \|\| x->post_handshake_auth);	(x->client_auth != GTLS_CLIENT_AUTH_NONE);	testPha	Pha.AClientAnswersWithItsIdentity
mtls-pha-random-failure-ignored	src/client/clientauth.c	  result = gtls_conn_draw(c, c->pha_ctx, sizeof c->pha_ctx);\n  if (result != GTLS_OK) {\n    return result;\n  }	  (void)gtls_conn_draw(c, c->pha_ctx, sizeof c->pha_ctx);	testPha	Pha.TheRandomSourceFails
mtls-pha-context-not-drawn	src/client/clientauth.c	  result = gtls_conn_draw(c, c->pha_ctx, sizeof c->pha_ctx);\n  if (result != GTLS_OK) {\n    return result;\n  }	  memset(c->pha_ctx, 0, sizeof c->pha_ctx);\n  result = GTLS_OK;	testPha	Pha.TheServersLimit
mtls-pha-offer-body-accepted	src/server/server.c	    result = gtls_msg_parse_ch_post_handshake_auth(e);\n    if (result != GTLS_OK) {\n      return gtls_conn_fail_parse(c, result);\n    }\n    o->pha = 1;	    result = gtls_msg_parse_ch_post_handshake_auth(e);\n    o->pha = 1;	testPha	PhaConfig.TheServerReadsTheOffer
alloc-auth-peer-oom-internal	src/client/clientauth.c	  c->peer = gcu_allocator_malloc(c->allocator, total);\n  if (c->peer == NULL) {\n    return gtls_conn_fail(c, GTLS_ERR_OOM, GTLS_ALERT_INTERNAL_ERROR);	  c->peer = gcu_allocator_malloc(c->allocator, total);\n  if (c->peer == NULL) {\n    return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);	testAllocauth	Cases/AllocAuthHandshake.*:AllocAuthPha.*
alloc-auth-pha-request-oom-internal	src/client/clientauth.c	  if (result != GTLS_OK) {\n    gtls_transcript_wipe(\&c->sec.pha_transcript);\n    return result;	  if (result != GTLS_OK) {\n    gtls_transcript_wipe(\&c->sec.pha_transcript);\n    return GTLS_ERR_INTERNAL;	testAllocauth	AllocAuthPha.*
alloc-auth-certificate-leak	src/client/clientauth.c	    result = gtls_conn_queue(c, epoch, m.data, m.len);\n    if (result != GTLS_OK) {\n      gtls_buf_free(\&m);\n      return result; /* gtls_conn_queue() has already failed the connection */	    result = gtls_conn_queue(c, epoch, m.data, m.len);\n    if (result != GTLS_OK) {\n      return result; /* gtls_conn_queue() has already failed the connection */	testAllocauth	Cases/AllocAuthHandshake.*:AllocAuthPha.*
wipeauth-raw-end-unwiped	src/msg/raw_transcript.c	  gtls_buf_free(\&t->buf); /* wipes the whole block before freeing it */	  t->buf.cap = 0;\n  gtls_buf_free(\&t->buf);	testWipeauth	WipeAuth.*
wipeauth-peer-unwiped	src/client/client.c	(void)gsec_wipe(c->peer, c->peer_block_len);		testWipeauth	WipeAuth.*
wipeauth-leaf-unwiped	src/client/client.c	    (void)gsec_wipe(c->leaf, c->leaf_len); /* a 1.3 server's is protected */	    (void)0;	testWipeauth	WipeAuth.*
wipeauth-ticket-plain-unwiped	src/server/server.c	    (void)gsec_wipe(p, sizeof *p);\n    drop_wire(c, wire, wire_len);	    drop_wire(c, wire, wire_len);	testWipeauth	WipeAuth.*
cv-empty-signature-decoded	src/msg/msg.c	    result = gtls_reader_vector(\&r, 2, 0, 0, \&sig);	    result = gtls_reader_vector(\&r, 2, 1, 0, \&sig);	testNegative	*CertificateVerifyEmptySignature
cv12-empty-signature-decoded	src/msg/msg.c	    result = gtls_reader_vector(\&r, 2, 0, 0, \&sig);	    result = gtls_reader_vector(\&r, 2, 1, 0, \&sig);	testClientauth12	ClientAuth12Flight.EachCheckOfTheClientsFlightHasItsResultAndAlert
ske-empty-signature-decoded	src/msg/msg.c	 decoding. */\n  if (result == GTLS_OK) {\n    result = gtls_reader_vector(\&r, 2, 0, 0, \&v);	 decoding. */\n  if (result == GTLS_OK) {\n    result = gtls_reader_vector(\&r, 2, 1, 0, \&v);	testNegative12	*SignatureEmpty
status-empty-response	src/msg/msg.c	if (result == GTLS_OK \&\& n == 0) {	if (0) {	testMsg	CertificateStatus.*:CertificateStaples.*
status-responders-cap	src/msg/msg.c	      over = 1; /* read on: the rest must still be well formed */	      (void)over;	testMsg	StatusRequest.*
status-type-ocsp-only	src/msg/msg.c	if (result == GTLS_OK \&\& type != GTLS_STATUS_TYPE_OCSP) {	if (0) {	testMsg	CertificateStatus.*:CertificateStaples.*
status-staples-cap	src/msg/msg.c	if (++c->staple_count > (limits->max_status_responses	if (0 \&\& ++c->staple_count > (limits->max_status_responses	testMsg	CertificateStaples.*
status-response-cap	src/msg/msg.c	if (result == GTLS_OK \&\& n > limits->max_status_response_bytes) {	if (result == GTLS_OK \&\& n > limits->max_status_response_bytes \&\& 0) {	testMsg	CertificateStatus.*:CertificateStaples.*
status-entry-forbidden	src/msg/msg.c	if (cert_entry_forbidden(exts[k].type)) {	if (0) {	testMsg	CertificateStaples.*
status-request-extensions-der	src/msg/msg.c	if (ext.len != 0 \&\& !der_sequence_whole(ext.p, ext.len)) {	if (0) {	testMsg	StatusRequest.*
status-sh-empty	src/msg/msg.c	return len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT; /* RFC 6066 section 8: empty */	return len == 0 ? GTLS_OK : GTLS_OK; /* RFC 6066 section 8: empty */	testMsg	ServerHelloStatusRequest.*
status-cr-empty	src/msg/msg.c	result = e->len == 0 ? GTLS_OK : GTLS_ERR_CORRUPT;\n        cr.has_status_request = 1;	result = GTLS_OK;\n        cr.has_status_request = 1;	testMsg	CertRequestStatus.*
status-staples-cap-unresolved	src/msg/msg.c	: limits->max_certificates)) {	: 0u)) {	testMsg	CertificateStaples.*
status-der-empty-sequence	src/msg/msg.c	return 0; /* RFC 6066 section 8: Extensions is SEQUENCE SIZE (1..MAX) */	(void)0; /* RFC 6066 section 8: Extensions is SEQUENCE SIZE (1..MAX) */	testMsg	StatusRequest.*
status-der-minimal-one-byte	src/msg/msg.c	return 0; /* the short form was needed */	(void)0; /* the short form was needed */	testMsg	StatusRequest.*
status-der-minimal-two-byte	src/msg/msg.c	return 0; /* a shorter form was needed */	(void)0; /* a shorter form was needed */	testMsg	StatusRequest.*
status-staple-max	src/msg/msg.c	staple_lens[i] > GTLS_STAPLE_MAX) {	staple_lens[i] > GTLS_STAPLE_MAX \&\& 0) {	testMsg	CertificateStaples.*
status-staple-null-length	src/msg/msg.c	if ((staples[i] != NULL) != (staple_lens[i] != 0)) {	if (staples[i] != NULL \&\& staple_lens[i] == 0) {	testMsg	CertificateStaples.*
status-request-builder-der	src/msg/msg.c	      !der_sequence_whole(request_extensions, request_extensions_len)) {	      0) {	testMsg	StatusRequest.*
status-type-unknown-unread	src/msg/msg.c	if (sr.status_type != GTLS_STATUS_TYPE_OCSP) {	if (0) {	testMsg	StatusRequest.*
status-entry-sct-flag	src/msg/msg.c	c->has_sct = 1;	c->has_sct = 0;	testMsg	NamedExtensions.*:CertificateStaples.*
status-entry-unknown-flag	src/msg/msg.c	c->has_unknown_entry_ext = 1;	c->has_unknown_entry_ext = 0;	testMsg	NamedExtensions.*:CertificateStaples.*
status-response-max	src/msg/msg.c	if (response_len > GTLS_STATUS_RESPONSE_MAX) {	if (response_len > 0xffffffu) {	testMsg	CertificateStatus.*
limit-status-responses-default-zero	src/core/core.c	  limits->max_revocation_checks = 64u;	  limits->max_status_responses = 10u;\n  limits->max_revocation_checks = 64u;	testCore	Limits.*
rev-staple-wrong-issuer	src/client/revocation.c	recv[1u + i] = 1u + c->peer_path.mid[c->peer_path.mid_count - 1u - i]; /* the leaf's side first */	recv[1u + i] = 1u + c->peer_path.mid[i]; /* the leaf's side first */	testRevocation	Revocation13.EveryStapleOfALongerPathIsCheckedAgainstTheCertificateAfterIt
rev-path-from-the-peers-list	src/client/revocation.c	der = received(c, recv[i], \&der_len);	der = received(c, i, \&der_len);	testRevocation	Both/Revocation13Modes.AStapleSignedByAnIssuerOnlyThePeerVouchesForIsBadCertificateStatus/*
rev13-no-staple-no-check	src/client/client.c	  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);	  result = c->staples_len == 0 ? GTLS_OK : gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);	testRevocation	Both/Revocation13Modes.ACrlInTheStoreRevokesALeafThatNamesNoResponder/*
rev-bad-staple-accepted-soft	src/client/revocation.c	} else if (r->verdict == GCERT_PATH_BAD_STAPLE) {	} else if (r->verdict == GCERT_PATH_BAD_STAPLE \&\& c->context->revocation_mode == GTLS_REVOCATION_SOFT) {\n    *result = GTLS_OK;\n  } else if (r->verdict == GCERT_PATH_BAD_STAPLE) {	testRevocation	Both/Revocation13Modes.*/Soft
rev-must-staple-ignored	src/client/revocation.c	if (feature == GTLS_EXT_STATUS_REQUEST) {	if (0) {	testRevocation	Revocation13.AMustStaple*
rev12-status-unsolicited	src/client/client.c	if (type == GTLS_HS_CERTIFICATE_STATUS \&\& c->status_echoed \&\& !c->status_seen) {	if (type == GTLS_HS_CERTIFICATE_STATUS \&\& !c->status_seen) {	testRevocation	Revocation12.ACertificateStatusWithoutAnEchoIsUnexpected
rev12-status-twice	src/client/client.c	c->status_seen = 1;	(void)0;	testRevocation	Revocation12.ASecondCertificateStatusIsUnexpected
rev13-intermediate-staple-on-leaf	src/client/revocation.c	      a->position = i;	      a->position = 0;	testRevocation	Revocation13.AnIntermediatesStapleIsCheckedAgainstItsOwnIssuer
rev12-status-before-certificate	src/client/client.c	    case GTLS_STATE_WAIT_CERT12:\n      if (type != GTLS_HS_CERTIFICATE) {	    case GTLS_STATE_WAIT_CERT12:\n      if (type == GTLS_HS_CERTIFICATE_STATUS \&\& c->status_echoed \&\& !c->status_seen) {\n        return on_certificate_status12(c, msg, msg_len);\n      }\n      if (type != GTLS_HS_CERTIFICATE) {	testRevocation	Revocation12.ACertificateStatusBeforeTheCertificateIsUnexpected
rev-leaf-scope-outcome-hidden	src/client/revocation.c	out->status = o->status;	out->status = o->status == GCERT_OUTCOME_NOT_CHECKED ? GCERT_OUTCOME_GOOD : o->status;	testRevocation	Revocation13.UnderLeafScope*
rev-leaf-scope-not-passed	src/client/revocation.c	in->scope = x->revocation_scope == GTLS_REVOCATION_SCOPE_LEAF ? GCERT_SCOPE_LEAF : GCERT_SCOPE_PATH;	in->scope = GCERT_SCOPE_PATH;	testRevocation	Revocation13.UnderLeafScope*
rev-hard-accepts-no-evidence	src/client/revocation.c	policy->soft_fail = x->revocation_mode == GTLS_REVOCATION_SOFT;	policy->soft_fail = 1;	testRevocation	Both/Revocation13Modes.NoEvidence*/Hard
rev-zeroed-context-refuses	src/client/revocation.c	policy->soft_fail = x->revocation_mode == GTLS_REVOCATION_SOFT;	policy->soft_fail = 0;	testRevocation	Revocation13.AZeroedContextWithNoEvidenceConnectsAndReportsUnchecked
rev13-check-skipped	src/client/client.c	  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);\n  if (result != GTLS_OK \|\| gtls_conn_suspended(c)) {\n    return result;\n  }	  (void)now;	testRevocation	Revocation13.AStapleThatSaysRevokedIsCertificateRevoked
rev12-check-skipped	src/client/client.c	  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT12, NULL, 0);\n  if (result != GTLS_OK \|\| gtls_conn_suspended(c)) {\n    return result;\n  }	  (void)now;	testRevocation	Revocation12.ARevokedCertificateStatusIsCertificateRevoked
rev12-echo-body	src/client/client.c	result = gtls_msg_parse_sh_status_request(sh->status_request, sh->status_request_len);	result = GTLS_OK;	testNegative12	Matrix/Failures12.FailWithTheirOwnResultAndAlert/StatusRequestWithABody
rev-hello-offer	src/client/client.c	p.status_request = 1;	p.status_request = 0;	testRevocation	RevocationOffer.*
rev-config-soft-fail	src/client/context.c	(config->revocation_policy->soft_fail != 0 \|\|	(0 \|\|	testRevocation	RevocationConfig.*
rev-wipe-staples	src/client/client.c	(void)gsec_wipe(c->staples, c->staples_len); /* as the chain they came with */	(void)0;	testRevocation	RevocationWipe.KeptStaplesAreWipedWhenTheConnectionIsFreed
rev-wipe-path	src/client/revocation.c	(void)gsec_wipe(p->path, p->n * sizeof *p->path);	(void)p->n;	testRevocation	Revocation13Stream.TheParsedPathAndTheChecksMemoryAreWipedBeforeTheyAreFreed
rev-must-staple-unjudged-unchecked	src/client/revocation.c	(staple == GCERT_STAPLE_UNJUDGED \|\| staple == GCERT_STAPLE_PENDING)) {	staple == GCERT_STAPLE_PENDING) {	testRevocation	Revocation13.AMustStapleLeafsStapleTheBudgetLeftUnjudgedIsUncheckedNotBad
rev-must-staple-usable	src/client/revocation.c	staple = r->outcomes[0].staple_status;	staple = r->outcomes[0].source == GCERT_SOURCE_STAPLE ? r->outcomes[0].staple_status : GCERT_STAPLE_NONE;	testRevocation	Revocation13.AMustStapleLeafsDelegatedStapleWhoseResponderTheStoreClearsConnects
rev-must-staple-pending-unchecked	src/client/revocation.c	(staple == GCERT_STAPLE_NONE \|\| staple == GCERT_STAPLE_BAD)) {	(staple == GCERT_STAPLE_NONE \|\| staple == GCERT_STAPLE_BAD \|\| staple == GCERT_STAPLE_PENDING)) {	testRevocation	Revocation13.AMustStapleLeafsStapleWaitingOnItsResponderIsUnchecked
rev-must-staple-pending-reason	src/client/revocation.c	leaf->reason = r->outcomes[0].staple_reason;	(void)leaf;	testRevocation	Revocation13.AMustStapleLeafsStapleWaitingOnItsResponderIsUnchecked
rev-must-staple-pending-partly	src/client/revocation.c	    if (staple == GCERT_STAPLE_PENDING) {	    if (0) {	testRevocation	Revocation13.AMustStapleLeafsStapleWaitingOnItsResponderIsUnchecked
rev-must-staple-none-or-bad	src/client/revocation.c	} else if (needs_staple \&\& (staple == GCERT_STAPLE_NONE	} else if (0 \&\& (staple == GCERT_STAPLE_NONE	testRevocation	Revocation13.AMustStapleLeafWithoutAStapleIsRefusedEvenWithAGoodStore
rev-summary-partly	src/client/revocation.c	if (o->status == GCERT_OUTCOME_UNCHECKED \&\& report->summary != GTLS_REVOCATION_BAD_STAPLE) {	if (0) {	testRevocation	Both/Revocation13Modes.NoEvidenceIsUncheckedUnderSoftAndRefusedUnderHard/*
rev-summary-bad-staple	src/client/revocation.c	      report->summary = GTLS_REVOCATION_BAD_STAPLE;	      (void)0;	testRevocation	Both/Revocation13Modes.AStaleStapleBesideAGoodStoreIsBadCertificateStatus/*
rev-peer-chain-report	src/client/clientauth.c	out->revocation = c->revocation;	(void)0;	testRevocation	Revocation12.ThePolicyCallbackSeesTheOutcomeAtTheServerHelloDone
status-stale-staple-sent	src/status/status.c	  if (now >= e->send_until) {	  if (0) {	testStatus	ThreeWays/Stapling.AStapleIsSentOnlyWhileFresh/*
status-revoked-staple-withheld	src/status/staple.c	    outcome = gtls_status_freshness(e, now);	    outcome = e->status == GCERT_REVOCATION_REVOKED ? GTLS_STAPLE_WITHHELD_STALE : gtls_status_freshness(e, now);	testStatus	ThreeWays/Stapling.ARevokedStapleIsSentAndTheClientRefuses/*
status12-echo-without-staple	src/server/server.c	  sp.ack_status_request = staples->der[0] != NULL;	  sp.ack_status_request = c->status_asked;	testStatus	ThreeWays/Stapling.*/Tls12
status12-staple-without-echo	src/server/server.c	  sp.ack_status_request = staples->der[0] != NULL;	  sp.ack_status_request = 0;	testStatus	ThreeWays/Stapling.*/Tls12
status13-staple-on-wrong-entry	src/status/staple.c	    out->der[i] = e->der;\n    out->len[i] = e->len;	    out->der[i == 0 ? 0 : i - 1u] = e->der;\n    out->len[i == 0 ? 0 : i - 1u] = e->len;	testStatus	ThreeWays/Stapling.AnIntermediatesStapleAloneGoesOnItsOwnEntry/*
server-revoked-client-under-request	src/client/clientauth.c	  result = gtls_conn_check_revocation(c, now, cont, NULL, 0);\n  if (result != GTLS_OK) {	  result = gtls_conn_check_revocation(c, now, cont, NULL, 0);\n  if (result != GTLS_OK \&\& c->context->client_auth == GTLS_CLIENT_AUTH_REQUEST) {\n    result = GTLS_OK;\n  }\n  if (result != GTLS_OK) {	testStatus	ThreeWays/ServerChecksClient.ARevokedClientIsRefusedUnderRequestAndRequire/*
server-unasked-client-staple	src/client/clientauth.c	(cert.staple_count != 0 \&\& !c->cr_status_asked)	0	testPha	Pha.AStapleARequestThatDidNotAskForIsRefused
pha-long-message-refused	src/client/stream.c	    if (mlen > q->len) {\n      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);	    if (mlen > q->len \|\| mlen > GTLS_RECORD_PLAIN_MAX) {\n      return gtls_conn_fail(c, GTLS_ERR_INTERNAL, GTLS_ALERT_INTERNAL_ERROR);	testPha	Pha.AMessageLongerThanARecordIsSentInSeveralRecords
rev-depth1-issuer-next-only	src/client/revocation.c	    want->issuer = t->issuer;\n    want->issuer_len = t->issuer_len;	    want->issuer = p->path[t->position + 1u].der;\n    want->issuer_len = p->path[t->position + 1u].der_len;	testFetch	ClientFetchScripted.AnIndirectCrlSignerOnThePathIsADepthOneWantWithItsIssuer
rev-depth1-issuer-next-only-below	src/client/revocation.c	    want->issuer = t->issuer;\n    want->issuer_len = t->issuer_len;	    want->issuer = p->path[t->position + 1u].der;\n    want->issuer_len = p->path[t->position + 1u].der_len;	testFetch	ClientFetchScripted.AnIndirectCrlSignerBelowItsCertificateIsADepthOneWantWithItsIssuer
status-torn-read	src/status/status.c	    (void)gcu_atomic_size_fetch_add(\&e->refs, 1u);	    (void)0;	testStatus	StatusStore.AReadersEntrySurvivesAReplacementAndARemovalUntilItIsReleased
status-unusable-stored	src/status/status.c	  if (rev.status != GCERT_REVOCATION_GOOD \&\& rev.status != GCERT_REVOCATION_REVOKED) {	  if (0) {	testStatus	StatusStore.AnUnusableResponseIsRefusedAndWhatWasHeldStays
status-must-staple-not-counted	src/status/staple.c	    gtls_status_count_missed(c->context->status_store);	    (void)0;	testStatus	ThreeWays/Stapling.AMustStapleIdentityWithoutAFreshStapleHandshakesReportedAndCounted/*
server-enforces-client-must-staple	src/client/revocation.c	  if (c->role == GTLS_ROLE_SERVER) {\n    needs_staple = 0;\n  }		testStatus	ThreeWays/ServerChecksClient.AClientsMustStapleIsReportedNotEnforced/*
rev-alert-not-by-role	src/client/revocation.c	*alert = c->role == GTLS_ROLE_SERVER ? GTLS_ALERT_BAD_CERTIFICATE\n                                         : GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;	*alert = GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;	testStatus	ServerChecksClient13.ABadClientStapleIsBadCertificate
rev-alert-server-for-client	src/client/revocation.c	*alert = c->role == GTLS_ROLE_SERVER ? GTLS_ALERT_BAD_CERTIFICATE\n                                         : GTLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;	*alert = GTLS_ALERT_BAD_CERTIFICATE;	testRevocation	Both/Revocation13Modes.AStaleStapleBesideAGoodStoreIsBadCertificateStatus/*
mtls-cr-no-status-request	src/client/context.c	build_one_request(c, 0, 1, names, lens, count, \&c->cr_msg, \&c->cr_len);	build_one_request(c, 0, 0, names, lens, count, \&c->cr_msg, \&c->cr_len);	testStatus	ServerChecksClient13.TheHandshakeRequestCarriesStatusRequest
status-send-until-no-skew	src/status/status.c	    *send_until = next_update - skew;	    *send_until = next_update;	testStatus	StatusStore.AGoodResponseIsStoredWithWhenItIsSentAndWhenItIsDue
status-send-until-no-skew-age	src/status/status.c	    *send_until = add_sat(this_update, max_age) - skew;	    *send_until = add_sat(this_update, max_age);	testStatus	StatusStore.WithoutNextUpdateTheAgeLimitDecidesAndThePolicyMovesTheTimes
status-refresh-past-window	src/status/status.c	    *refresh_at = *send_from + (int64_t)(width / 2u);	    *refresh_at = this_update + (int64_t)(width / 2u);	testStatus	StatusStore.AShortValidityIsRefreshedInsideTheWindowItIsSentIn
status-unsendable-stored	src/status/status.c	  if (send_until <= send_from \|\| now >= send_until) {	  if (send_until <= send_from) {	testStatus	StatusStore.AResponseThatCannotBeSentIsRefusedAndWhatWasHeldStays
status-older-replaces	src/status/status.c	  } else if (e->this_update < s->entries[at]->this_update) {	  } else if (0) {	testStatus	StatusStore.AnOlderResponseDoesNotReplaceANewerOne
status-parser-limit-mismatch	src/status/status.c	  if (gr == GCERT_ERR_LIMIT \|\| gr == GCERT_ERR_OOM) {	  if (0) {	testStatus	StatusStore.TheParsersLimitIsPassedThrough
status12-leaf-only-ignored	src/status/staple.c	    } else if (leaf_only \&\& i != 0) {	    } else if (0) {	testStatus	ThreeWays/Stapling.FreshStaplesAreSentAndTheClientUsesThem/Tls12
status-room-unchecked	src/status/staple.c	((!leaf_only \&\& e->len > ENTRY_STAPLE_MAX) \|\| used > room \|\| cost > room - used)	((!leaf_only \&\& e->len > ENTRY_STAPLE_MAX) \|\| (0 \&\& used > room))	testStatus	ThreeWays/Stapling.AStapleThatDoesNotFitTheOutputIsWithheld/*:ClientStaples13.AStapleThatDoesNotFitTheClientsOutputIsWithheld
status-entry-max-unchecked	src/status/staple.c	(!leaf_only \&\& e->len > ENTRY_STAPLE_MAX)	(0)	testStatus	StapleChooser.*
status-asked-any-type	src/server/server.c	      c->status_asked = sr.ocsp;	      c->status_asked = 1;	testStatus	ThreeWays/Stapling.AClientHellosStatusRequestIsReadWhole/*
status-responders-limit-refused	src/server/server.c	    if (result == GTLS_ERR_LIMIT) {\n      c->status_asked = 1;\n    } else if	    if (0) {\n      c->status_asked = 1;\n    } else if	testStatus	ThreeWays/Stapling.AClientHellosStatusRequestIsReadWhole/*
status-responders-limit-early	src/msg/msg.c	      over = 1; /* read on: the rest must still be well formed */	      return GTLS_ERR_LIMIT;	testMsg	StatusRequest.*
client-staples-unasked	src/client/clientauth.c	c->status_asked = c->version != 0x0303u \&\& cr.has_status_request;	c->status_asked = c->version != 0x0303u;	testStatus	ClientStaples13.ARequestWithoutStatusRequestIsAnsweredWithoutStaples
server-revoked-client-under-require	src/client/clientauth.c	  result = gtls_conn_check_revocation(c, now, cont, NULL, 0);\n  if (result != GTLS_OK) {\n    return refused(c, result);	  result = c->context->client_auth == GTLS_CLIENT_AUTH_REQUIRE ? GTLS_OK : gtls_conn_check_revocation(c, now, cont, NULL, 0);\n  if (result != GTLS_OK) {\n    return refused(c, result);	testStatus	ThreeWays/ServerChecksClient.ARevokedClientIsRefusedUnderRequestAndRequire/*
server-path-unknown-unchecked	src/client/clientauth.c	  c->peer_has_path = pathed;	  c->peer_has_path = pathed \&\& !c->seam_no_not_after;	testStatus	ServerChecksClientPath.*
status13-report-before-flight	src/server/server.c	  if (result == GTLS_OK) {\n    gtls_staples_commit(c, \&c->scratch.flight.staples.report);\n  }\n  gtls_staples_release(c, \&c->scratch.flight.staples);\n  (void)gsec_wipe(c->scratch.flight.ecdhe	  if (c->scratch.flight.staples.report.count != 0) {\n    gtls_staples_commit(c, \&c->scratch.flight.staples.report);\n  }\n  gtls_staples_release(c, \&c->scratch.flight.staples);\n  (void)gsec_wipe(c->scratch.flight.ecdhe	testStatus	ThreeWays/Stapling.AFlightThatFailsReportsNothingSentAndCountsNothing/Tls13:ThreeWays/Stapling.AFlightThatFailsReportsNothingSentAndCountsNothing/Message
status12-report-before-flight	src/server/server.c	  if (result == GTLS_OK) {\n    gtls_staples_commit(c, \&c->scratch.flight.staples.report);\n  }\n  gtls_staples_release(c, \&c->scratch.flight.staples);\n  (void)gsec_wipe(c->scratch.flight.sig	  if (c->scratch.flight.staples.report.count != 0) {\n    gtls_staples_commit(c, \&c->scratch.flight.staples.report);\n  }\n  gtls_staples_release(c, \&c->scratch.flight.staples);\n  (void)gsec_wipe(c->scratch.flight.sig	testStatus	ThreeWays/Stapling.AFlightThatFailsReportsNothingSentAndCountsNothing/Tls12
client-report-before-answer	src/client/clientauth.c	    c->staple_pending = staples.report; /* reported once the flight is queued */	    c->staple_pending = staples.report;\n    gtls_staples_commit(c, \&staples.report);	testStatus	ClientStaples13.AnAnswerThatFailsReportsNothingSentAndCountsNothing
status-entry-send-from	src/status/staple.c	    entry->send_from = e->send_from;	    (void)0;	testStatus	ThreeWays/Stapling.AClientThatDidNotAskIsSentNone/*
fetch-suspend-before-possession	src/client/client.c	  c->state = GTLS_STATE_WAIT_CV;\n  return GTLS_OK;\n}	  c->state = GTLS_STATE_WAIT_CV;\n  return gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);\n}	testFetch	ClientFetchScripted.NoSuspensionBeforeTheServersFinishedVerifies
fetch-want-for-anchor	src/client/revocation.c	    want->position = t->position;	    want->position = t->position + 1u;	testFetch	ClientFetchScripted.EveryWantIsAboutAPathCertificateAndNeverTheAnchor
fetch-nonce-unchecked	src/client/revocation.c	      a->nonce = a->kind == GCERT_EVIDENCE_OCSP ? s->want[i].nonce : NULL;	      a->nonce = NULL;	testFetch	Ways/ClientFetch.AFetchedAnswerIsBoundToItsRequestsNonce/*
fetch-non-http-fetchable	src/client/revocation.c	      url->fetchable = t->urls[k].fetchable \&\& http_url(url->url, url->len);	      url->fetchable = 1;	testFetch	Ways/ClientFetch.OnlyHttpUrlsAreFetchable/*
fetch-message-fed-while-suspended	src/client/client.c	  if (gtls_conn_suspended(c)) {\n    /* Waiting for revocation evidence: held unread, in order, and judged	  if (0) {\n    /* Waiting for revocation evidence: held unread, in order, and judged	testFetch	ClientFetchScripted.AFeedWhileSuspendedIsHeldAndJudgedAfterTheResume
fetch-stream-fed-while-suspended	src/client/stream.c	    if (gtls_conn_suspended(c)) {\n      /* Waiting for revocation evidence: the rest is held unread	    if (0) {\n      /* Waiting for revocation evidence: the rest is held unread	testFetch	ServerFetchStream.DataThatComesWhileSuspendedIsHeldAndReadAfterTheResume
fetch-unavailable-good-under-hard	src/client/revocation.c	    decided = rev_judge(c, \&p, r, may_suspend, \&result, \&alert);	    decided = rev_judge(c, \&p, r, may_suspend, \&result, \&alert);\n    if (result == GTLS_ERR_CERT_UNCHECKED) {\n      result = GTLS_OK;\n      decided = REV_GO_ON;\n    }	testFetch	Ways/ClientFetch.UnavailableIsUncheckedRefusedUnderHardAndReportedUnderSoft/*
fetch-resume-with-open-want	src/client/revocation.c	    if (w->want[i].state == GTLS_FETCH_NONE) {\n      return GTLS_ERR_INVALID;	    if (0) {\n      return GTLS_ERR_INVALID;	testFetch	Ways/ClientFetch.AResumeWithAWantOpenIsInvalidAndChangesNothing/*
fetch-oversized-answer-stored	src/client/revocation.c	  if (len > bound \|\|	  if (len > (bound \| SIZE_MAX) \|\|	testFetch	Ways/ClientFetch.AnAnswerOverItsBoundIsLimitAndUnavailable/*
fetch-ticket-while-suspended	src/server/server.c	  if (gtls_conn_suspended(c)) {\n    return GTLS_OK;\n  }\n  c->state = GTLS_STATE_CONNECTED;\n  return gtls_server_issue_tickets(c, now);	  if (gtls_conn_suspended(c)) {\n    return gtls_server_issue_tickets(c, now);\n  }\n  c->state = GTLS_STATE_CONNECTED;\n  return gtls_server_issue_tickets(c, now);	testFetch	Ways/ServerFetch.SuspendsAfterTheClientsFinishedAndSendsNoTicketUntilTheVerdict/*
fetch-trailing-bytes-unexpected	src/client/client.c	      return len > 0 ? gtls_conn_hold(c, (unsigned)epoch, p, len) : GTLS_OK;	      return len > 0 ? gtls_conn_unexpected(c) : GTLS_OK;	testFetch	ClientFetchScripted.BytesAfterTheFinishedInItsFeedAreHeldAndJudgedAfterTheResume
fetch-hold-bound-handshake-only	src/client/revocation.c	  return total > SIZE_MAX - app ? SIZE_MAX : total + app;	  return total > SIZE_MAX - app ? SIZE_MAX : total;	testFetch	ServerFetchStream.HeldRecordsAreBoundedByTheHandshakeAndApplicationBuffersTogether:ClientFetchScripted.WhatTheMessageInterfaceHoldsIsBoundedByItsBytes
fetch-hold-charges-framing	src/client/revocation.c	  if (framing != 0 \&\& !hold_charge(c, len)) {	  if (framing != 0 \&\& !hold_charge(c, len + framing)) {	testFetch	ClientFetchScripted.WhatTheMessageInterfaceHoldsIsBoundedByItsBytes
fetch-hold-alert-decode-error	src/client/revocation.c	    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  if (framing != 0) {	    return gtls_conn_fail(c, GTLS_ERR_LIMIT, GTLS_ALERT_DECODE_ERROR);\n  }\n  if (framing != 0) {	testFetch	ClientFetchScripted.WhatTheMessageInterfaceHoldsIsBoundedByItsBytes
fetch-replay-within-app-buffer	src/client/stream.c	  c->app_in.max = SIZE_MAX;	  (void)0;	testFetch	ServerFetchStream.HeldDataPastTheApplicationBufferAndAClosureAreAllReadAtTheResume
fetch-answers-total-unbounded	src/client/revocation.c	  if (len > bound \|\| c->rev_wait->answer_bytes > c->limits.max_revocation_answer_bytes \|\|\n      len > c->limits.max_revocation_answer_bytes - c->rev_wait->answer_bytes) {	  if (len > bound) {	testFetch	Ways/ClientFetch.TheAnswersTogetherAreBounded/*
fetch-crl-bound-default	src/client/revocation.c	        ? c->context->revocation_limits.max_crl_bytes\n	        ? GCERT_CRL_BYTES_DEFAULT\n	testFetch	Ways/ClientFetch.TheConfiguredCrlBoundIsTheWantsBound/*
fetch-report-kept-while-suspended	src/client/revocation.c	    memset(c->revocation, 0, sizeof *c->revocation);\n    result = rev_suspend(	    result = rev_suspend(	testFetch	ClientFetchStream.EndOfStreamWhileSuspendedIsTruncated
fetch-budget-first-run-unbounded	src/client/revocation.c	      r->checks < c->limits.max_revocation_checks \&\& !budget_cut(r);	      !budget_cut(r);	testFetch	Ways/ClientFetch.TheTwoRunsShareTheBudget/*
fetch-budget-rerun-full	src/client/revocation.c	        c->limits.max_revocation_checks - w->spent, now, \&r);	        c->limits.max_revocation_checks, now, \&r);	testFetch	Ways/ClientFetch.TheTwoRunsShareTheBudget/*
fetch-budget-report-second-only	src/client/revocation.c	    report->checks = w->spent + r->checks;	    report->checks = r->checks;	testFetch	Ways/ClientFetch.TheTwoRunsShareTheBudget/*
fetch-no-second-suspension	src/client/revocation.c	may_suspend = w->earlier == NULL \&\&	may_suspend = 0 \&\&	testFetch	Ways/ClientFetch.AnUnusableOcspAnswerIsFollowedByTheCrl/*
fetch-first-answers-forgotten	src/client/revocation.c	  from[0] = w->earlier;	  from[0] = NULL;	testFetch	Ways/ClientFetch.AnUnusableOcspAnswerIsFollowedByTheCrl/*
fetch-second-asks-ocsp-again	src/client/revocation.c	if (earlier != NULL \&\& !crl_url(\&t->urls[k])) {	if (0) {	testFetch	Ways/ClientFetch.AnUnusableOcspAnswerIsFollowedByTheCrl/*
fetch-second-takes-ocsp	src/client/revocation.c	want->max_ocsp_bytes = t->depth == 0 \&\& earlier == NULL ?	want->max_ocsp_bytes = t->depth == 0 ?	testFetch	Ways/ClientFetch.AnUnusableOcspAnswerIsFollowedByTheCrl/*
fetch-second-answer-bytes-anew	src/client/revocation.c	        next->answer_bytes = w->answer_bytes;	        (void)0;	testFetch	Ways/ClientFetch.TheAnswersOfBothSuspensionsAreBoundedTogether/*
fetch-second-checks-forgotten	src/client/revocation.c	w->spent = r->checks + (earlier != NULL ? earlier->spent : 0);	w->spent = r->checks;	testFetch	Ways/ClientFetch.TheReportCountsEveryRun/*
early-decline-ignored	src/client/client.c	c->context->max_early_data != 0 \&\& !c->decline_early;	c->context->max_early_data != 0;	testEarly	EarlyClient.AConnectionCanDeclineToOfferEarlyData
fetch-close-while-suspended	src/client/stream.c	  if (gtls_conn_suspended(c)) {\n    /* Nothing is sent while the handshake waits for revocation evidence:	  if (0) {\n    /* Nothing is sent while the handshake waits for revocation evidence:	testFetch	Ways/ClientFetch.AConnectionFreedWhileSuspendedLeaksNothing/Tls13
fetch-server12-finished-while-suspended	src/server/server.c	  result = gtls_server_finish_client_auth(c, now, GTLS_REV_SERVER12);\n  if (result != GTLS_OK \|\| gtls_conn_suspended(c)) {	  result = gtls_server_finish_client_auth(c, now, GTLS_REV_SERVER12);\n  if (result != GTLS_OK) {	testFetch	ServerFetch12.NoTicketIsSentBeforeOrWithoutTheVerdict
rev-resume-past-bound	src/client/clientauth.c	  if (now > bound \|\| count == 0 \|\| count > GTLS_REV_IDS_MAX) {	  if ((now > bound \&\& 0) \|\| count == 0 \|\| count > GTLS_REV_IDS_MAX) {	testRevresume	Both/RevResume.PastTheBoundAFullHandshakeChecksAgain/*
rev-stale-not-reported	src/client/revocation.c	out->stale = o->stale;	out->stale = 0;	testRevocation	Both/Revocation13Modes.AnExpiredCrlThatListsTheLeafRefusesItUnlessItIsAHold/*
rev-crl-issuers-not-passed	src/client/revocation.c	  in->pool_count = x->crl_issuer_count;	  in->pool_count = 0;	testRevresume	Both/RevResume.AListOfACrlIssuerOffThePathDecides/*
rev-crl-issuers-client-only	src/client/revocation.c	  in->pool_count = x->crl_issuer_count;	  in->pool_count = x->role == GTLS_ROLE_CLIENT ? x->crl_issuer_count : 0;	testRevresume	Both/RevResume.AListOfACrlIssuerOffThePathDecides/*ServerChecks
rev-crl-issuers-server-only	src/client/revocation.c	  in->pool_count = x->crl_issuer_count;	  in->pool_count = x->role == GTLS_ROLE_SERVER ? x->crl_issuer_count : 0;	testRevresume	Both/RevResume.AListOfACrlIssuerOffThePathDecides/*ClientChecks
rev-crl-issuers-borrowed	src/client/context.c	    c->crl_issuer_ptr[i] = der;	    c->crl_issuer_ptr[i] = config->revocation_crl_issuers[i];	testRevresume	Both/RevResume.AListOfACrlIssuerOffThePathDecides/*
rev-crl-issuers-in-the-peers-path	src/client/verify.c	  verdict = gcert_chain_build_policy(x->trust, certificate->der[0],\n      certificate->der_len[0], pool, \&certificate->der_len[1],\n      certificate->count - 1u, unix_time	  size_t pool_len[GTLS_CERT_MAX];\n  size_t n = certificate->count - 1u;\n  for (i = 0; i < n; i++) {\n    pool_len[i] = certificate->der_len[i + 1u];\n  }\n  for (i = 0; i < x->crl_issuer_count \&\& n < GTLS_CERT_MAX; i++, n++) {\n    pool[n] = x->crl_issuer_ptr[i];\n    pool_len[n] = x->crl_issuer_len[i];\n  }\n  verdict = gcert_chain_build_policy(x->trust, certificate->der[0],\n      certificate->der_len[0], pool, pool_len,\n      n, unix_time	testRevresume	Both/RevResume.CrlIssuersAreNeitherAnchorsNorLinksOfThePeersPath/*
rev-crl-issuers-as-anchors	src/client/context.c	    c->crl_issuer_len[i] = len;	    c->crl_issuer_len[i] = len;\n    GCERT_TrustStore * anchors;\n    memcpy(\&anchors, \&c->trust, sizeof anchors);\n    (void)gcert_trust_add_der(anchors, der, len);	testRevresume	Both/RevResume.CrlIssuersAreNeitherAnchorsNorLinksOfThePeersPath/*
rev-crl-issuers-not-in-fingerprint	src/client/context.c	fp_cert(\&h, \&c->crl_issuers[i])	GTLS_OK	testRevresume	Both/RevResume.ASessionMadeUnderOneRevocationConfigurationDoesNotResumeUnderAnother/*
rev-crl-issuers-room-for-the-anchor-too	src/client/context.c	const size_t most = GCERT_X509_CHAIN_MAX + 1u;	const size_t most = GCERT_X509_CHAIN_MAX + 2u;	testRevresume	Both/RevResume.TheMostCrlIssuersFitBesideTheLongestPath/*
rev-depth1-issuer-next-above-position	src/client/revocation.c	    want->issuer = t->issuer;\n    want->issuer_len = t->issuer_len;	    want->issuer = p->path[t->position + 1u].der;\n    want->issuer_len = p->path[t->position + 1u].der_len;	testRevresume	Both/RevResume.ACrlIssuerOffThePathIsAWantWithItsIssuer/*
rev-crl-issuers-unbounded	src/client/context.c	  if (room < longest \|\| count > room - longest) {	  if (room == 0 \&\& longest == 0) {	testRevocation	RevocationConfig.TheCrlIssuerCertificatesAreReadAndBoundedWhenTheContextIsMade
rev-crl-issuers-past-the-longest-path	src/client/context.c	const size_t longest = c->limits.max_certificates < most ? c->limits.max_certificates : most;	const size_t longest = most < 3u ? most : 3u;	testRevocation	RevocationConfig.TheCrlIssuerCertificatesAreReadAndBoundedWhenTheContextIsMade
rev-crl-issuers-unparsed	src/client/context.c	    if (gcert_x509_parse(der, len, \&c->crl_issuers[i]) != GCERT_OK) {	    if (gcert_x509_parse(der, len, \&c->crl_issuers[i]) != GCERT_OK \&\& 0) {	testRevocation	RevocationConfig.TheCrlIssuerCertificatesAreReadAndBoundedWhenTheContextIsMade
rev-delta-only-not-reported	src/client/revocation.c	out->delta_only = o->delta_only;	out->delta_only = 0;	testRevocation	Both/Revocation13Modes.ADeltaCrlAloneRefusesALeafItRevokesForGood/*
rev-unread-not-reported	src/client/revocation.c	out->unread = o->unread;	out->unread = GCERT_UNREAD_NONE;	testRevresume	Both/RevResume.ARevocationTheBudgetLeftUnreadRefusesUnderSoft/*
rev-unread-accepted	src/client/revocation.c	} else if (r->verdict == GCERT_PATH_UNREAD_REVOCATION) {	} else if (0) {	testRevresume	Both/RevResume.ARevocationTheBudgetLeftUnreadRefusesUnderSoft/*
rev-refresh-not-kept	src/client/revocation.c	  if (decided == REV_REFUSE \&\& rev_keep_refresh(c, \&p, r)) {	  if (0) {	testRevresume	Both/RevResume.ARefusalOnOldEvidenceSaysWhatToFetch/*
rev-refresh-not-kept-after-a-fetch	src/client/revocation.c	    if (result != GTLS_OK \&\& rev_keep_refresh(c, \&p, r)) {	    if (0) {	testRevresume	Both/RevResume.ARefusalOnOldEvidenceSaysWhatToFetch/*
rev-refresh-suspends	src/client/revocation.c	return rev_wait_new(c, p, r, 0, NULL, 0, NULL, \&c->rev_refresh) == GTLS_OK;	return rev_wait_new(c, p, r, 0, NULL, 0, NULL, \&c->rev_wait) == GTLS_OK;	testRevresume	Both/RevResume.ARefusalOnOldEvidenceSaysWhatToFetch/*
rev-keep-unverified	src/client/revocation.c	    gr = gcert_revstore_add_fetched(\&in, now, \&held);	    int into = 0;\n    gr = kind == GCERT_EVIDENCE_CRL ? gcert_revstore_add_crl(in.store, der, len, GCERT_STORE_FETCHED, now, \&into) : gcert_revstore_add_ocsp(in.store, der, len, GCERT_STORE_FETCHED, now, \&into);\n    held = (size_t)into;	testRevresume	Both/RevResume.ForgedAnswersToARefreshLetNobodyThrough/*
rev-keep-without-the-nonce	src/client/revocation.c	  a.nonce = kind == GCERT_EVIDENCE_OCSP ? want->nonce : NULL;	  a.nonce = NULL;	testRevresume	Both/RevResume.WhatARefusedConnectionKeeps/*
rev-keep-past-the-bound	src/client/revocation.c	  if (len > want_bound(want, kind)) {\n    return GTLS_ERR_LIMIT;	  if (0) {\n    return GTLS_ERR_LIMIT;	testRevresume	Both/RevResume.WhatARefusedConnectionKeeps/*
rev-store-not-told-the-policy	src/client/context.c	    (void)gcert_revstore_serve(c->revocation_store, config->revocation_policy);	    (void)gcert_revstore_serve(c->revocation_store, NULL);	testRevresume	Both/RevResume.TheStoreKeepsWhatTheContextsPolicyTakes/*
rev-stale-accepted-soft	src/client/revocation.c	  if (r->verdict == GCERT_PATH_REVOKED) {	  if (r->verdict == GCERT_PATH_REVOKED \&\& report->outcome[0].stale \&\& c->context->revocation_mode == GTLS_REVOCATION_SOFT) {\n    *result = GTLS_OK;\n  } else if (r->verdict == GCERT_PATH_REVOKED) {	testRevresume	Both/RevResume.AStaleListThatRevokesRefusesInEitherRole/*
rev-stale-resumption-store-not-asked	src/client/clientauth.c	  for (i = 0; i < count \&\& x->revocation_store != NULL; i++) {	  for (i = 0; i < count \&\& x->revocation_store != NULL \&\& 0; i++) {	testRevresume	Both/RevResume.AStaleListThatRevokesPassesItOverAndRefuses/*
rev-stale-response-stored	src/status/status.c	    if (rev.stale) {	    if (0) {	testStatus	StatusStore.AStaleRevocationIsNotOneToSend
rev-resume-store-not-asked	src/client/clientauth.c	  for (i = 0; i < count \&\& x->revocation_store != NULL; i++) {	  for (i = 0; i < count \&\& x->revocation_store != NULL \&\& 0; i++) {	testRevresume	Both/RevResume.ARevocationTheStoreTookAfterTheSessionPassesItOver/*
rev-resume-mode-not-in-fingerprint	src/client/context.c	      (int64_t)c->revocation_mode, (int64_t)c->revocation_scope,	      (int64_t)0, (int64_t)c->revocation_scope,	testRevresume	Both/RevResume.ASessionMadeUnderOneRevocationConfigurationDoesNotResumeUnderAnother/*
rev-session-past-server-not-after	src/session/session.c	  if (unix_time > session->server_not_after \|\|	  if (0 \|\|	testRevresume	Both/RevResume.AClientDoesNotOfferASessionPastTheServersNotAfter/*
rev-status-on-resumption-12	src/client/client.c	    case GTLS_STATE_WAIT_NST12:\n      if (type != GTLS_HS_NEW_SESSION_TICKET) {	    case GTLS_STATE_WAIT_NST12:\n      if (type == GTLS_HS_CERTIFICATE_STATUS \&\& c->resumed) {\n        return GTLS_OK;\n      }\n      if (type != GTLS_HS_NEW_SESSION_TICKET) {	testResume12	Resume12.ACertificateStatusInAnAbbreviatedHandshakeIsUnexpected
rev-ticket-sealed-without-ids	src/server/server.c	  if (c->rev_seals) {\n    p->rev = 1;	  if (0) {\n    p->rev = 1;	testRevresume	Both/RevResume.UpToTheBoundItResumesAndReportsResumed/*ServerChecks
rev-pha-wait-holds-data	src/client/revocation.c	  return c->rev_wait != NULL \&\& c->rev_wait->cont != GTLS_REV_SERVER_PHA;	  return c->rev_wait != NULL;	testRevresume	PhaRevocation.FetchingWaitsWhileApplicationDataFlows
rev-pha-chain-before-verdict	src/client/clientauth.c	  return gtls_conn_pha_answer_open(c) \|\| c->pha_state == GTLS_PHA_WAIT_REVOCATION;	  return gtls_conn_pha_answer_open(c);	testRevresume	PhaRevocation.FetchingWaitsWhileApplicationDataFlows
rev-resume-bound-exclusive	src/client/clientauth.c	  if (now > bound \|\| count == 0 \|\| count > GTLS_REV_IDS_MAX) {	  if (now >= bound \|\| count == 0 \|\| count > GTLS_REV_IDS_MAX) {	testRevresume	Both/RevResume.UpToTheBoundItResumesAndReportsResumed/*
rev-configured-resumes-unsealed	src/client/clientauth.c	  if (!rev) {\n    return !x->rev_configured;	  if (!rev) {\n    return 1;	testRevresume	RevResumeUnsealed.AConfiguredClientDoesNotOfferASessionThatSealedNoRevocation
rev-unconfigured-ignores-sealed	src/client/clientauth.c	  if (!rev) {\n    return !x->rev_configured;	  if (!rev \|\| !x->rev_configured) {\n    return !x->rev_configured \|\| !rev;	testRevresume	Both/RevResume.AStapleHoldsTheSessionOfAClientWithNoRevocationSetting/*
rev-seal-unchecked-not-rechecked	src/client/revocation.c	      until = recheck; /* left unchecked	      until = INT64_MAX; /* left unchecked	testRevresume	Both/RevResume.AnUncheckedCertificateBoundsItByTheRecheckInterval/*
rev-seal-staples-ignored-unconfigured	src/client/revocation.c	  if (!x->rev_configured \&\& !rev_decided(p, report)) {	  if (!x->rev_configured) {	testRevresume	Both/RevResume.AStapleHoldsTheSessionOfAClientWithNoRevocationSetting/*
session-sealable-not-after-unknown	src/client/client.c	  if ((c->peer_has_path \&\& !c->peer_not_after_known) \|\|\n      (c->context->rev_configured	  if ((0) \|\|\n      (c->context->rev_configured	testRevresume	Both/RevResume.AClientThatCannotReadTheServersNotAfterKeepsNoSession/*
session-sealable-unidentified	src/client/client.c	      (c->rev_seals \&\& (c->rev_unidentified \|\| c->rev_id_count == 0))) {\n    c->ticket_withheld = 1;	      (0)) {\n    c->ticket_withheld = 1;	testRevresume	RevResumeUnidentified.NothingResumableIsMadeAndEachEndSaysSo
rev-ticket-identity-unidentified	src/server/server.c	      (c->rev_seals \&\& (c->rev_unidentified \|\| c->rev_id_count == 0))) {\n    return 0;	      (0)) {\n    return 0;	testRevresume	RevResumeUnidentified.NothingResumableIsMadeAndEachEndSaysSo
rev-pha-not-checked	src/client/clientauth.c	    result = gtls_conn_check_revocation(c, now, GTLS_REV_SERVER_PHA, NULL, 0);	    result = GTLS_OK;	testRevresume	PhaRevocation.ARevokedOrHardUncheckedChainFailsTheConnection
rev-pha-request-staple-refused	src/client/clientauth.c	  c->cr_status_asked = 1; /* this request asks	  c->cr_status_asked = 0; /* this request asks	testRevresume	PhaRevocation.TheClientStaplesAndTheServerJudgesTheStaple
rev-pha-request-not-asking	src/client/context.c	    result = build_one_request(c, 0, 1, names, lens, count, \&c->pha_cr_msg, \&c->pha_cr_len);	    result = build_one_request(c, 0, 0, names, lens, count, \&c->pha_cr_msg, \&c->pha_cr_len);	testPha	Pha.TheRequestAsksForStaplesAndTheAnswerMayCarryThem
rev-pha-client-staples-unasked	src/client/clientauth.c	  c->status_asked = cr.has_status_request;	  c->status_asked = 1;	testRevresume	PhaRevocation.ARequestThatDoesNotAskGetsNoStaple
rev-store-not-stored-unreported	src/client/revocation.c	    report->not_stored = r->not_stored;\n		testRevresume	Both/RevResume.AListKnownToBeOutdatedLetsNobodyThroughAsGood/*
rev-fp-not-in-identity	src/client/context.c	  if (result == GTLS_OK \&\& c->rev_configured) {\n    result = gtls_from_gsec(gsec_sha256_update(\&h, c->rev_fp,	  if (result == GTLS_OK \&\& 0) {\n    result = gtls_from_gsec(gsec_sha256_update(\&h, c->rev_fp,	testRevresume	Both/RevResume.ASessionMadeUnderOneRevocationConfigurationDoesNotResumeUnderAnother/*ServerChecks
rev-fp-recheck-clamped	src/client/context.c	      (int64_t)c->rev_recheck_given, p->clock_skew,	      (int64_t)c->rev_recheck, p->clock_skew,	testRevresume	Both/RevResume.TheRecheckIsHeldToTheTicketLifetimeAndTheClampIsNotFingerprinted/*
rev-fp-answer-limits	src/client/context.c	      (int64_t)c->limits.max_revocation_checks, (int64_t)c->limits.max_status_response_bytes,\n      (int64_t)c->limits.max_revocation_answer_bytes,	      (int64_t)c->limits.max_revocation_checks,	testRevresume	Both/RevResume.ASessionMadeUnderOneRevocationConfigurationDoesNotResumeUnderAnother/*
rev-client-resumed-nothing-carried	src/client/client.c	  const GTLS_Session * o = c->offer;\n\n  if (o == NULL) {	  const GTLS_Session * o = c->offer;\n\n  if (1) {	testResume12	Resume12.ARenewedSessionCarriesOnWhatTheResumedOneSealed
rev-client-resumed-not-after-dropped	src/client/client.c	  c->peer_not_after = o->server_not_after;\n  c->peer_not_after_known = o->server_not_after != INT64_MAX;	  c->peer_not_after_known = 0;	testRevresume	Both/RevResume.UpToTheBoundItResumesAndReportsResumed/*
alert-key13-in-the-clear	src/client/stream.c	  alert_key13(c);\n  if (c->wr_epoch == GTLS_EPOCH_INITIAL) {	  if (c->wr_epoch == GTLS_EPOCH_INITIAL) {	testStream	Stream.AnAlertAfterTheServersFinishedIsSealedUnderTheKeyTheServerReads
alert-key13-no-dummy-ccs	src/client/stream.c	if (c->context->middlebox_compat \&\& ccs_once(c) != GTLS_OK) {	if (0 \&\& ccs_once(c) != GTLS_OK) {	testStream	Stream.AnAlertAfterTheServersFinishedIsSealedUnderTheKeyTheServerReads
alert-key13-finished-unmarked	src/client/client.c	  c->server_finished_read = 1;\n		testStream	Stream.AnAlertAfterTheServersFinishedIsSealedUnderTheKeyTheServerReads
rev-held-rec-freed-unwiped	src/client/stream.c	  gtls_buf_free(\&c->held_rec); /* wiped */	  gcu_allocator_free(c->held_rec.allocator, c->held_rec.data);\n  c->held_rec.data = NULL;\n  c->held_rec.len = 0;\n  c->held_rec.cap = 0;	testRevsweep	RevSweepWipe.RecordsHeldWhileSuspendedAndTheirDataAreWiped
rev-held-msg-replayed-unwiped	src/client/revocation.c	    gtls_buf_free(\&c->held_msg); /* wiped: some of it was secret */	    gcu_allocator_free(c->held_msg.allocator, c->held_msg.data);\n    c->held_msg.data = NULL;\n    c->held_msg.len = 0;\n    c->held_msg.cap = 0;	testRevsweep	RevSweepWipe.MessagesHeldWhileSuspendedAreWiped
rev-held-msg-dropped-unwiped	src/client/revocation.c	  gtls_buf_free(\&c->held_msg);\n  gtls_buf_free(\&c->held_rec);\n  c->held_charge = 0;	  gcu_allocator_free(c->held_msg.allocator, c->held_msg.data);\n  c->held_msg.data = NULL;\n  c->held_msg.len = 0;\n  c->held_msg.cap = 0;\n  gtls_buf_free(\&c->held_rec);\n  c->held_charge = 0;	testRevsweep	RevSweepWipe.MessagesHeldWhileSuspendedAreWiped
rev-answer-copy-unwiped	src/client/revocation.c	        (void)gsec_wipe(w->answer[i].der, w->answer[i].len);\n		testRevsweep	RevSweepWipe.CopiedAnswersAreWiped
status-entry-unwiped	src/status/status.c	    (void)gsec_wipe(e->der, e->len);\n    gcu_allocator_free(a, e->der);	    gcu_allocator_free(a, e->der);	testRevsweep	RevSweepWipe.StatusStoreEntriesAreWipedWhenReplacedRemovedAndFreed
rev-answer-copy-leaked	src/client/revocation.c	        gcu_allocator_free(c->allocator, w->answer[i].der);\n		testRevsweep	Cases/RevSweep.FailingEachAllocationAcrossAFetchIsOomAndLeaksNothing/Tls13ClientChecks
rev-hold-oom-unreported	src/client/revocation.c	  if (result != GTLS_OK) {\n    return gtls_conn_fail(c, result, GTLS_ALERT_INTERNAL_ERROR);\n  }\n  return GTLS_OK;\n}\n\n/** 1 for a URL	  if (result != GTLS_OK) {\n    return GTLS_OK;\n  }\n  return GTLS_OK;\n}\n\n/** 1 for a URL	testRevsweep	Cases/RevSweep.FailingEachAllocationAcrossAFetchIsOomAndLeaksNothing/Tls13ServerChecks
status-set-oom-entry-leaked	src/status/status.c	    if (e != NULL) {\n      gcu_allocator_free(s->allocator, e);\n    }\n    return GTLS_ERR_OOM;	    return GTLS_ERR_OOM;	testRevsweep	RevSweepStatusStore.FailingEachAllocationKeepsWhatWasHeldAndLeaksNothing
rev-held-rec-dropped-unwiped	src/client/revocation.c	  gtls_buf_free(\&c->held_msg);\n  gtls_buf_free(\&c->held_rec);\n  c->held_charge = 0;	  gtls_buf_free(\&c->held_msg);\n  gcu_allocator_free(c->held_rec.allocator, c->held_rec.data);\n  c->held_rec.data = NULL;\n  c->held_rec.len = 0;\n  c->held_rec.cap = 0;\n  c->held_charge = 0;	testRevsweep	RevSweepWipe.RecordsHeldWhileSuspendedAndTheirDataAreWiped
fuzz-rev-answers-not-passed	src/client/revocation.c	      a->der = s->answer[i].der;	      a->der = NULL;	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-status-stale-stored	src/status/status.c	  if (send_until <= send_from || now >= send_until) {	  if (send_until <= send_from) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
alert-key13-early-under-0rtt	src/client/stream.c	  if (c->wr_epoch == GTLS_EPOCH_EARLY) {\n    if (c->early_status	  if (c->wr_epoch == GTLS_EPOCH_EARLY) {\n    return;\n    if (c->early_status	testAlertkey	AlertKey.ARefusalWithEarlyDataEndsItAndIsSealedUnderTheClientHandshakeKey
alert-key13-early-no-eoed	src/client/stream.c	!end_early_once(c)) {	!1) {	testAlertkey	AlertKey.ARefusalWithEarlyDataEndsItAndIsSealedUnderTheClientHandshakeKey
alert-key13-finished-marked-after-revocation	src/client/client.c	  c->server_finished_read = 1;\n  /* The server is authenticated: its path is checked for revocation, and\n   * then the caller's policy may still refuse its chain, before anything of\n   * this client's goes out. The check may suspend the handshake here for\n   * evidence the caller fetches; the rest then runs when it resumes. */\n  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);\n	  result = gtls_conn_check_revocation(c, now, GTLS_REV_CLIENT13, msg, msg_len);\n  c->server_finished_read = 1;\n	testAlertkey	AlertKey.ARefusalAfterTheServersFinishedIsSealedUnderTheClientHandshakeKey
alert-key13-finished-marked-after-policy	src/client/client.c	  result = gtls_conn_run_peer_policy(c);\n  if (result != GTLS_OK) {\n    return result;\n  }\n	  c->server_finished_read = 0;\n  result = gtls_conn_run_peer_policy(c);\n  c->server_finished_read = 1;\n  if (result != GTLS_OK) {\n    return result;\n  }\n	testAlertkey	AlertKey.ARefusalAfterTheServersFinishedIsSealedUnderTheClientHandshakeKey
rev-plain-buf-free-unwiped	src/msg/msg.c	    (void)gsec_wipe(b->data, b->cap);\n    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	testRevsweep	RevSweepWipe.RecordsHeldWhileSuspendedAndTheirDataAreWiped
fuzz-held-records-dropped	src/client/stream.c	  result = stream_take(c, c->held_rec.data, c->held_rec.len, now, \&used);	  result = GTLS_OK; used = c->held_rec.len; (void)now;	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-inter-staple-withheld	src/status/staple.c	    } else if (leaf_only \&\& i != 0) {	    } else if (i != 0) {	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
fuzz-server-check-skipped	src/client/clientauth.c	  result = gtls_conn_check_revocation(c, now, cont, NULL, 0);	  result = GTLS_OK; (void)cont; (void)now;	testFuzzseeds	FuzzSeeds.EverySeedRunsCleanThroughItsHarness
hybrid-order-swapped	src/client/client.c	  return group == GTLS_GROUP_X25519MLKEM768 ? 0u : ecdh_len;\n}\n\n/** Where its ECDH part starts, beside an ML-KEM part of @p kem_len bytes. */\nstatic size_t ecdh_at(GTLS_Group group, size_t kem_len) {\n  return group == GTLS_GROUP_X25519MLKEM768 ? kem_len : 0u;	  (void)group;\n  return ecdh_len;\n}\n\n/** Where its ECDH part starts, beside an ML-KEM part of @p kem_len bytes. */\nstatic size_t ecdh_at(GTLS_Group group, size_t kem_len) {\n  (void)group;\n  (void)kem_len;\n  return 0u;	testHybrid
hybrid-client-secret-order	src/client/client.c	      out + ecdh_at(group, GTLS_KEM_SS_LEN), \&n);\n  if (result != GTLS_OK) {\n    return result;\n  }\n  if (c->mlkem_dk == NULL ||\n      kem->decaps(c->mlkem_dk, c->mlkem_dk_len,\n          kx + kem_at(group, plen), kem->ct_len,\n          out + kem_at(group, n)) != GSEC_OK) {	      out + kem_at(group, GTLS_KEM_SS_LEN), \&n);\n  if (result != GTLS_OK) {\n    return result;\n  }\n  if (c->mlkem_dk == NULL ||\n      kem->decaps(c->mlkem_dk, c->mlkem_dk_len,\n          kx + kem_at(group, plen), kem->ct_len,\n          out + ecdh_at(group, n)) != GSEC_OK) {	testHybrid	HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc
hybrid-server-secret-order	src/client/client.c	out + kem_at(group, ecdh_secret_len(ecdh)));\n  if (r == GSEC_ERR_CORRUPT) {\n    return GTLS_ERR_PROTOCOL;\n  }\n  if (r != GSEC_OK) {\n    return r == GSEC_ERR_IO ? GTLS_ERR_IO : GTLS_ERR_INTERNAL;\n  }\n  result = ecdh_draw(c, ecdh);\n  if (result == GTLS_OK) {\n    result = ecdh_public(c, ecdh, mine->pub + ecdh_at(group, kem->ct_len));\n  }\n  if (result != GTLS_OK) {\n    return result == GTLS_ERR_PROTOCOL ? GTLS_ERR_INTERNAL : result;\n  }\n  mine->pub_len = kem->ct_len + plen;\n  result = ecdh_secret(c, ecdh, kx + ecdh_at(group, kem->ek_len), plen,\n      out + ecdh_at(group, GTLS_KEM_SS_LEN), \&n);	out + ecdh_at(group, ecdh_secret_len(ecdh)));\n  if (r == GSEC_ERR_CORRUPT) {\n    return GTLS_ERR_PROTOCOL;\n  }\n  if (r != GSEC_OK) {\n    return r == GSEC_ERR_IO ? GTLS_ERR_IO : GTLS_ERR_INTERNAL;\n  }\n  result = ecdh_draw(c, ecdh);\n  if (result == GTLS_OK) {\n    result = ecdh_public(c, ecdh, mine->pub + ecdh_at(group, kem->ct_len));\n  }\n  if (result != GTLS_OK) {\n    return result == GTLS_ERR_PROTOCOL ? GTLS_ERR_INTERNAL : result;\n  }\n  mine->pub_len = kem->ct_len + plen;\n  result = ecdh_secret(c, ecdh, kx + ecdh_at(group, kem->ek_len), plen,\n      out + kem_at(group, GTLS_KEM_SS_LEN), \&n);	testHybrid	HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout
mlkem-ek-check-skipped	src/client/client.c	  if (r == GSEC_ERR_CORRUPT) {\n    return GTLS_ERR_PROTOCOL;\n  }	  if (r == GSEC_ERR_CORRUPT) {\n    r = GSEC_OK;\n  }	testHybrid	HybridServer.AnEncapsulationKeyThatFailsTheModulusCheckIsIllegalParameter
mlkem-ct-length-longer	src/client/client.c	  if (kx_len != kem->ct_len + plen) {	  if (kx_len < kem->ct_len + plen) {	testHybrid	HybridClient.EachWrongServerShareLengthIsIllegalParameter
mlkem-ct-length-shorter	src/client/client.c	  if (kx_len != kem->ct_len + plen) {	  if (kx_len > kem->ct_len + plen) {	testHybrid	HybridClient.EachWrongServerShareLengthIsIllegalParameter
mlkem-ct-length-alert	src/client/client.c	  if (kx_len != kem->ct_len + plen) {\n    return GTLS_ERR_PROTOCOL;	  if (kx_len != kem->ct_len + plen) {\n    return GTLS_ERR_INTERNAL;	testHybrid	HybridClient.EachWrongServerShareLengthIsIllegalParameter
mlkem-ek-length-longer	src/client/client.c	  if (kx_len != kem->ek_len + plen) {	  if (kx_len < kem->ek_len + plen) {	testHybrid	HybridServer.EachWrongClientShareLengthIsIllegalParameter
mlkem-ek-length-shorter	src/client/client.c	  if (kx_len != kem->ek_len + plen) {	  if (kx_len > kem->ek_len + plen) {	testHybrid	HybridServer.EachWrongClientShareLengthIsIllegalParameter
mlkem-decaps-failure-alert	src/client/client.c	    return GTLS_ERR_INTERNAL;\n  }\n  *out_len = GTLS_KEM_SS_LEN + n;	    return GTLS_ERR_PROTOCOL;\n  }\n  *out_len = GTLS_KEM_SS_LEN + n;	testHybrid	HybridClient.ADecapsulationThatFailsIsInternalError
hybrid-client-ecdh-part	src/client/client.c	      out + ecdh_at(group, GTLS_KEM_SS_LEN), \&n);\n  if (result != GTLS_OK) {\n    return result;\n  }\n  if (c->mlkem_dk == NULL	      out + ecdh_at(group, GTLS_KEM_SS_LEN), \&n);\n  if (result != GTLS_OK) {\n    n = ecdh_secret_len(ecdh);\n  }\n  if (c->mlkem_dk == NULL	testHybrid	HybridClient.AnEcdhPartTheCurveRefusesIsIllegalParameter
hybrid-server-ecdh-part	src/client/client.c	      out + ecdh_at(group, GTLS_KEM_SS_LEN), \&n);\n  if (result != GTLS_OK) {\n    return result;\n  }\n  *out_len	      out + ecdh_at(group, GTLS_KEM_SS_LEN), \&n);\n  if (result != GTLS_OK) {\n    n = ecdh_secret_len(ecdh);\n  }\n  *out_len	testHybrid	HybridServer.AnEcdhPartTheCurveRefusesIsIllegalParameter
hybrid-tls12-context	src/client/context.c	        goto invalid; /* a hybrid group for a context without TLS 1.3, which alone has them */	        (void)0; /* a hybrid group for a context without TLS 1.3, which alone has them */	testHybrid	HybridDefaults.AContextWithoutTls13HasNoHybridAndRefusesOne
hybrid-default-second-share	src/client/client.c	        out[n++] = x->groups[i];\n        break;	        break;	testHybrid	HybridDefaults.AClientListsBothHybridsFirstAndSharesX25519MLKEM768ThenX25519:HybridLoopback.AClassicalOnlyServerTakesTheDefaultClientsSecondShare
hybrid-p256-order-swapped	src/client/client.c	  return group == GTLS_GROUP_X25519MLKEM768 ? 0u : ecdh_len;\n}\n\n/** Where its ECDH part starts, beside an ML-KEM part of @p kem_len bytes. */\nstatic size_t ecdh_at(GTLS_Group group, size_t kem_len) {\n  return group == GTLS_GROUP_X25519MLKEM768 ? kem_len : 0u;	  (void)group;\n  (void)ecdh_len;\n  return 0u;\n}\n\n/** Where its ECDH part starts, beside an ML-KEM part of @p kem_len bytes. */\nstatic size_t ecdh_at(GTLS_Group group, size_t kem_len) {\n  (void)group;\n  return kem_len;	testHybrid	HybridClientShares.SecP256r1MLKEM768IsThePointThenTheKeyAndSharesItsP256Key:HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc:HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout
hybrid-one-kem-share	src/client/client.c	    if (*kem_drawn) {\n      return GTLS_ERR_INVALID; /* one decapsulation key is kept, for one hybrid share */\n    }\n		testHybrid	HybridClientShares.TwoHybridSharesInOneHelloAreRefused
hybrid-under-tls12	src/server/server.c	    if (!gtls_group_is_hybrid((unsigned)x->groups[i]) \&\&\n        has_u16(	    if (\n        has_u16(	testHybrid	HybridTls12.*
hybrid-preferred	src/server/server.c	(hybrid_only \&\& !gtls_group_is_hybrid((unsigned)x->groups[i]))) {	(hybrid_only \&\& 0)) {	testHybrid	HybridServerChoice.*:HybridLoopback.*
wipe-client-hybrid-partial	src/client/client.c	  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);	  (void)gsec_wipe(c->scratch.ecdhe, 32);	testHybrid	HybridClientWipe.*
wipe-server-hybrid-partial	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.ecdhe, sizeof c->scratch.flight.ecdhe);	  (void)gsec_wipe(c->scratch.flight.ecdhe, 32);	testHybrid	HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout
wipe-client-mlkem-dk	src/client/client.c	  (void)gsec_wipe(c->sec.p384, sizeof c->sec.p384);\n  drop_mlkem_dk(c);\n	  (void)gsec_wipe(c->sec.p384, sizeof c->sec.p384);\n	testHybrid	HybridClientWipe.*
wipe-client-hybrid-partial-failure	src/client/client.c	  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);	  (void)gsec_wipe(c->scratch.ecdhe, 32);	testHybrid	HybridClientWipe.EveryFailureAtTheShareLeavesNothing:HybridClient.ACiphertextThatDoesNotDecryptFailsAtTheFinishedNotAtTheShare
wipe-client-mlkem-dk-classical	src/client/client.c	  (void)gsec_wipe(c->sec.p384, sizeof c->sec.p384);\n  drop_mlkem_dk(c);\n	  (void)gsec_wipe(c->sec.p384, sizeof c->sec.p384);\n	testHybrid	HybridClientWipe.ADefaultClientAnsweredInAClassicalGroupDropsTheKey
wipe-hybrid-any-message-client	src/client/client.c	  (void)gsec_wipe(c->scratch.ecdhe, sizeof c->scratch.ecdhe);	  (void)gsec_wipe(c->scratch.ecdhe, 32);	testWipe	Wipe.NoSecretReachesAFreedBlockWhenTheHandshakeFailsAtAnyMessage
wipe-hybrid-any-stage-server	src/server/server.c	  (void)gsec_wipe(c->scratch.flight.ecdhe, sizeof c->scratch.flight.ecdhe);	  (void)gsec_wipe(c->scratch.flight.ecdhe, 32);	testWipe	WipeStream.AServerThatFailsAtAnyStageHoldsNothingAfterwards
mlkem-dk-kept-on-failure	src/client/client.c	  (void)gsec_wipe(\&c->sec, sizeof c->sec);\n  drop_mlkem_dk(c);\n	  (void)gsec_wipe(\&c->sec, sizeof c->sec);\n	testHybrid	HybridDecapsulationKey.AClientThatFailsBeforeTheServerHelloFreesIt
mlkem-dk-leaked-on-free	src/client/client.c	  drop_mlkem_dk(c);\n  /* The one wipe of the connection	  /* The one wipe of the connection	testHybrid	HybridDecapsulationKey.AClientFreedWhileHoldingItLeavesNothing
mlkem-dk-wiped-not-freed	src/client/client.c	    gcu_allocator_free(c->allocator, c->mlkem_dk);\n    c->mlkem_dk = NULL;\n		testHybrid	HybridClientWipe.*:HybridDecapsulationKey.*
wipe-client-mlkem-dk-short	src/client/client.c	(void)gsec_wipe(c->mlkem_dk, c->mlkem_dk_len);	(void)gsec_wipe(c->mlkem_dk, GSEC_MLKEM768_DK_LEN);	testHybrid	HybridClientWipe.NoPartOfTheSecretOrTheKey*
wipe-client-mlkem-dk-tail	src/client/client.c	(void)gsec_wipe(c->mlkem_dk, c->mlkem_dk_len);	(void)gsec_wipe(c->mlkem_dk, c->mlkem_dk_len - 64u);	testHybrid	HybridClientWipe.NoPartOfTheSecretOrTheKey*
buf-free-wipe-short	src/msg/msg.c	(void)gsec_wipe(b->data, b->cap);\n    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	(void)gsec_wipe(b->data, b->cap / 2u);\n    gcu_allocator_free(b->allocator, b->data);\n  }\n  if (b != NULL) {	testWipe	WipeBuf.*
buf-grow-wipe-short	src/msg/msg.c	memcpy(grown, b->data, b->len);\n      (void)gsec_wipe(b->data, b->cap);	memcpy(grown, b->data, b->len);\n      (void)gsec_wipe(b->data, b->len / 2u);	testWipe	WipeBuf.*
buf-reserve-wipe-short	src/msg/msg.c	memcpy(room, b->data, b->len);\n  }\n  if (b->data != NULL) {\n    (void)gsec_wipe(b->data, b->cap);	memcpy(room, b->data, b->len);\n  }\n  if (b->data != NULL) {\n    (void)gsec_wipe(b->data, b->len / 2u);	testWipe	WipeBuf.*
app-fail-wipe-short	src/client/client.c	(void)gsec_wipe(c->app_in.data, c->app_in.cap);	(void)gsec_wipe(c->app_in.data, 32u);	testWipe	WipeStream.PlaintextNotYetRead*
early-fail-wipe-server-short	src/client/client.c	(void)gsec_wipe(c->early_in.data, c->early_in.cap);	(void)gsec_wipe(c->early_in.data, c->early_in.cap / 8u);	testWipe	WipeEarly.AConnectionThatFails*
early-fail-wipe-client-short	src/client/client.c	(void)gsec_wipe(c->early_sent.data, c->early_sent.cap);\n    }\n    c->early_sent.len = 0;	(void)gsec_wipe(c->early_sent.data, 64u);\n    }\n    c->early_sent.len = 0;	testEarly	EarlyEnd.AClientThatFails*
conn-leaf-wipe-short	src/client/client.c	(void)gsec_wipe(c->leaf, c->leaf_len);	(void)gsec_wipe(c->leaf, c->leaf_len / 4u);	testWipeauth	WipeAuth.NothingOfAnAuthenticated*
wipeauth-peer-short	src/client/client.c	(void)gsec_wipe(c->peer, c->peer_block_len);	(void)gsec_wipe(c->peer, c->peer_block_len / 4u);	testWipeauth	WipeAuth.NothingOfAnAuthenticated*
rev-wipe-staples-short	src/client/client.c	(void)gsec_wipe(c->staples, c->staples_len);	(void)gsec_wipe(c->staples, c->staples_len / 4u);	testRevocation	RevocationWipe.KeptStaples*
session-ticket-wipe-short	src/session/session.c	(void)gsec_wipe(ticket, s->ticket_len);	(void)gsec_wipe(ticket, s->ticket_len / 2u);	testWipe	WipeResume.AFreed*
ticket-open-block-short	src/session/ticket.c	(void)gsec_wipe(big, n);\n    gcu_allocator_free(allocator, big);	(void)gsec_wipe(big, n / 2u);\n    gcu_allocator_free(allocator, big);	testTicket	TicketIdentity.OpeningFailsCleanly*
rev-answer-copy-short	src/client/revocation.c	(void)gsec_wipe(w->answer[i].der, w->answer[i].len);	(void)gsec_wipe(w->answer[i].der, w->answer[i].len / 2u);	testRevsweep	RevSweepWipe.CopiedAnswers*
status-entry-short	src/status/status.c	(void)gsec_wipe(e->der, e->len);	(void)gsec_wipe(e->der, e->len / 2u);	testRevsweep	RevSweepWipe.StatusStoreEntries*
ticket-release-short	src/session/ticket.c	(void)gsec_wipe(p->id_block, p->id_block_len);	(void)gsec_wipe(p->id_block, p->leaf_len);	testTicket	TicketIdentity.AReleasedBlock*
resumed-peer-wipe-short	src/client/client.c	(void)gsec_wipe(c->peer, c->peer_block_len);	(void)gsec_wipe(c->peer, c->peer_len[0]);	testWipeauth	WipeAuth.AResumedIdentity*
host-unwiped	src/client/client.c	(void)gsec_wipe(c->host, c->host_len);		testWipeauth	WipeAuth.TheNamesAndChains*
sni-wipe-short	src/client/client.c	(void)gsec_wipe(c->client_sni, c->client_sni_len);	(void)gsec_wipe(c->client_sni, c->client_sni_len / 2u);	testWipeauth	WipeAuth.TheNamesAndChains*
sni-replaced-unwiped	src/server/server.c	(void)gsec_wipe(c->client_sni, c->client_sni_len);		testWipeauth	WipeAuth.TheServerName*
identity-chain-unwiped	src/client/context.c	(void)gsec_wipe(id->chain, id->chain_bytes);	(void)gsec_wipe(id->chain, id->chain_bytes / 2u);	testWipeauth	WipeAuth.TheNamesAndChains*
identity-names-unwiped	src/client/context.c	(void)gsec_wipe(id->names, id->names_bytes);		testWipeauth	WipeAuth.TheNamesAndChains*
rev-report-unwiped	src/client/client.c	(void)gsec_wipe(c->revocation, sizeof *c->revocation);		testRevsweep	RevSweepWipe.CopiedAnswers*
rev-answer-table-unwiped	src/client/revocation.c	(void)gsec_wipe(w->answer, w->count * sizeof *w->answer);		testRevsweep	RevSweepWipe.CopiedAnswers*
client-signature-unwiped	src/client/clientauth.c	(void)gsec_wipe(big, cap);	(void)gsec_wipe(big, cap / 2u);	testSlhdsa	SlhDsaSchemes.EachSignsAClientsCertificateVerify
server-signature-unwiped	src/server/server.c	(void)gsec_wipe(big, cap);	(void)gsec_wipe(big, cap / 2u);	testSlhdsa	SlhDsaSchemes.EachSignsAServersCertificateVerify
tls12-ske-hybrid-curve	src/client/client.c	  if ((ske.group != GTLS_GROUP_X25519 \&\& ske.group != GTLS_GROUP_SECP256R1 \&\&\n          ske.group != GTLS_GROUP_SECP384R1) ||\n      !offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, ske.group)) {	  if (!offered_u16(c, GTLS_EXT_SUPPORTED_GROUPS, ske.group)) {	testNegative12	*HybridCurve*
hrr-group-already-shared	src/client/client.c	        share_sent(c, sh->group)) {	        (unsigned)c->share_groups[0] == sh->group) {	testHybrid	HybridClientRetry.ARetryForAGroupAlreadySharedIsIllegal
schedule-first-32-only	src/schedule/schedule.c	        s->hlen, ecdhe, ecdhe_len, s->handshake));	        s->hlen, ecdhe, ecdhe_len > 32u ? 32u : ecdhe_len, s->handshake));	testHybrid	HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout:HybridClient.AServerThatDisagreesOnlyInTheSecondHalfIsNotAgreedWith
schedule-first-64-only	src/schedule/schedule.c	        s->hlen, ecdhe, ecdhe_len, s->handshake));	        s->hlen, ecdhe, ecdhe_len > 64u ? 64u : ecdhe_len, s->handshake));	testHybrid	HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout:HybridClient.AServerThatDisagreesOnlyInTheSecondHalfIsNotAgreedWith
p384-hybrid-secret-length	src/client/client.c	return group == GTLS_GROUP_SECP384R1 ? 48u : 32u;	(void)group;\n  return 32u;	testHybrid	HybridServer.EachGroupsShareAndSecretAreTheRfcsLayout
p384-hybrid-kem-set	src/client/client.c	return group == GTLS_GROUP_SECP384R1MLKEM1024 ? \&mlkem1024 : \&mlkem768;	(void)group;\n  (void)mlkem1024;\n  return \&mlkem768;	testHybrid	HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc:HybridClientShares.*
p384-hybrid-not-a-hybrid	src/client/client.c	 ||\n      group == GTLS_GROUP_SECP384R1MLKEM1024;	;	testHybrid	HybridDefaults.AContextWithoutTls13HasNoHybridAndRefusesOne:HybridClient.EachGroupCompletesAgainstAServerWrittenFromTheRfc
PLANTS
}

bindir=build/linux/release/apps

copy_tree() {
  rm -rf "$scratch/tree" "$scratch/src" "$scratch/obj"
  mkdir -p "$scratch/tree"
  (cd "$root" && git ls-files -co --exclude-standard -z | xargs -0 -I{} cp -p --parents {} "$scratch/tree/")
}

# 0: built and passed; 1: built, and the test failed; 2: did not build.
build_test() {
  (cd "$scratch/tree" && make "$bindir/$1" PREFIX="$PREFIX" -j2 >"$scratch/build.txt" 2>&1)
}

run_test() {
  # $1 binary, $2 filter, $3 mode
  if [ "${3:-}" = valgrind ]; then
    (cd "$scratch/tree" && LD_LIBRARY_PATH="$bindir:$PREFIX/lib/ghoti.io" \
        timeout "$limit" valgrind --error-exitcode=1 --track-origins=yes --suppressions=tests/valgrind.supp \
        "$bindir/$1" --gtest_brief=1 ${2:+--gtest_filter="$2"} >"$scratch/out.txt" 2>&1)
    return $?
  fi
  (cd "$scratch/tree" && LD_LIBRARY_PATH="$bindir:$PREFIX/lib/ghoti.io" \
      timeout "$limit" "$bindir/$1" ${2:+--gtest_filter="$2"} >"$scratch/out.txt" 2>&1)
}

# Apply a plant to the scratch copy: exactly one match, or an error.
apply_plant() {
  python3 - "$scratch/tree/$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:4]
old = old.replace("\\&", "&").replace("\\|", "|").replace("\\n", "\n")
new = new.replace("\\&", "&").replace("\\|", "|").replace("\\n", "\n")
s = open(path).read()
if s.count(old) != 1:
    sys.exit("expected exactly one match, found %d" % s.count(old))
open(path, "w").write(s.replace(old, new))
PY
}


# What a failing run means. $1 exit status, $2 gtest filter, $3 mode, $4 the
# output file. Prints "caught NAMES" or "error WHY"; the caller has already
# dealt with a status of 0. A non-zero status alone is not a catch: a timeout
# (124), a signal (128 and up: a crash, or the kill that follows a timeout), or
# an exit with no gtest FAILED line (a tree that does not run, a missing
# library, a harness that died) is a broken scratch tree, and crediting it
# would let a broken tree "catch" every plant. A catch is a gtest test
# reported FAILED, one that matches the plant's filter when it has one. A
# Valgrind plant is caught by Valgrind reporting errors, since the test itself
# passes.
classify() {
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import fnmatch, re, sys
rc, flt, mode, path = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
text = open(path, errors="replace").read()
if rc == 124:
    print("error timed out (a hang is not a failed test)")
elif rc >= 128:
    # A crash is a catch only when it is attributable: the last test gtest
    # announced ([ RUN ]) never reported OK or FAILED, so the binary died in
    # it, and it matches the plant's filter (or expect). Unplanted, the whole
    # run passed, so that test passes without the plant.
    running = None
    for line in text.splitlines():
        m = re.match(r"\[ RUN      \] (\S+)", line)
        if m:
            running = m.group(1)
        elif running and re.match(r"\[       OK \] %s[ $]|\[  FAILED  \] %s[ $,]" % (re.escape(running), re.escape(running)), line + " "):
            running = None
    want = [f for f in flt.split("-")[0].split(":") if f] if flt else []
    if running is None:
        print("error killed by signal %d with no test running (a crash is not a failed test)" % (rc - 128))
    elif want and not any(fnmatch.fnmatchcase(running, w) for w in want):
        print("error killed by signal %d in %s, outside the filter '%s'" % (rc - 128, running, flt))
    else:
        print("caught by crash in %s (signal %d)" % (running, rc - 128))
elif mode == "valgrind":
    m = re.findall(r"ERROR SUMMARY: (\d+) errors", text)
    if m and int(m[-1]) > 0:
        print("caught valgrind (%s errors)" % m[-1])
    else:
        print("error exit %d with no Valgrind error reported" % rc)
else:
    failed = []
    for line in text.splitlines():
        m = re.match(r"\[  FAILED  \] (\S+\.\S+?)(?:,| \(|\s*$)", line)
        if m and m.group(1) not in failed:
            failed.append(m.group(1))
    if not failed:
        print("error exit %d with no gtest FAILED line" % rc)
    else:
        want = [f for f in flt.split("-")[0].split(":") if f] if flt else []
        hit = [f for f in failed if not want or any(fnmatch.fnmatchcase(f, w) for w in want)]
        if hit:
            print("caught %s%s" % (hit[0], " (+%d more)" % (len(hit) - 1) if len(hit) > 1 else ""))
        else:
            print("error only tests outside the filter '%s' failed: %s" % (flt, failed[0]))
PY
}

# classify() on made-up output: the runner's own gate, run with --anchors.
classify_selftest() {
  t=$(mktemp "${TMPDIR:-/tmp}/gtls-classify.XXXXXX")
  bad=0
  check() { # want-prefix rc filter mode text
    printf '%s\n' "$5" >"$t"
    got=$(classify "$2" "$3" "$4" "$t")
    case "$got" in "$1"*) ;; *) echo "controls: classify($2,'$3','$4') said '$got', wanted '$1...'" >&2; bad=1 ;; esac
  }
  f='[  FAILED  ] Records.OpenWipes (3 ms)
[  FAILED  ] 1 test, listed below:
[  FAILED  ] Records.OpenWipes'
  check "caught Records.OpenWipes" 1 "" "" "$f"
  check "caught Records.OpenWipes" 1 "Records.Open*" "" "$f"
  check "caught Records.OpenWipes" 1 "Other.*:Records.Open*" "" "$f"
  check "error only tests outside" 1 "Other.*" "" "$f"
  check "error killed by signal 11 with no test running" 139 "" "" "$f"
  check "error killed by signal 9 with no test running" 137 "" "" "$f"
  c='[ RUN      ] Records.A
[       OK ] Records.A (1 ms)
[ RUN      ] Records.OpenWipes'
  check "caught by crash in Records.OpenWipes" 139 "" "" "$c"
  check "caught by crash in Records.OpenWipes" 134 "Records.Open*" "" "$c"
  check "error killed by signal 11 in Records.OpenWipes, outside" 139 "Other.*" "" "$c"
  check "error killed by signal 11 with no test running" 139 "" "" "[ RUN      ] Records.A
[       OK ] Records.A (1 ms)"
  check "error killed by signal 11 with no test running" 139 "" "" "[ RUN      ] Records.A
[  FAILED  ] Records.A (1 ms)"
  check "error timed out" 124 "" "" "$f"
  check "error exit 1 with no gtest" 1 "" "" "error while loading shared libraries"
  check "error exit 1 with no gtest" 1 "" "" "[  PASSED  ] 4 tests."
  check "caught valgrind" 1 "" valgrind "==1== ERROR SUMMARY: 3 errors from 2 contexts"
  check "error exit 1 with no Valgrind" 1 "" valgrind "==1== ERROR SUMMARY: 0 errors from 0 contexts"
  check "error killed" 139 "" valgrind "==1== ERROR SUMMARY: 3 errors from 2 contexts"
  rm -f "$t"
  return $bad
}

# The object a source file builds into, in the release tree.
object_of() {
  echo "build/linux/release/objects/${1#src/}" | sed 's/\.c$/.o/'
}

if [ "${1:-}" = "--anchors" ]; then
  # Fast and needs no build: every plant's text is in the tree exactly once,
  # so a plant that stopped applying (the code moved) fails `make test` rather
  # than going quietly unmeasured.
  plants | python3 -c '
import sys
root = sys.argv[1]
bad = 0
n = 0
for line in sys.stdin:
    line = line.rstrip("\n")
    if not line:
        continue
    name, path, old = line.split("\t")[:3]
    old = old.replace("\\&", "&").replace("\\|", "|").replace("\\n", "\n")
    text = open(root + "/" + path).read()
    n += 1
    if text.count(old) != 1:
        print("controls: %s: its text occurs %d times in %s (stale plant)" % (name, text.count(old), path), file=sys.stderr)
        bad = 1
if n < 40:
    print("controls: only %d plants" % n, file=sys.stderr)
    bad = 1
print("controls: %d plants, each applying exactly once" % n)
sys.exit(bad)
' "$root" || exit 1
  classify_selftest || exit 1
  echo "controls: the verdict on a run (caught, or an error for a crash, a timeout, no FAILED line, a failure outside the filter) holds on made-up output"
  exit 0
fi

: "${PREFIX:?set PREFIX to the prefix holding cutil, security and certificate}"
limit=${CONTROLS_TIMEOUT:-600}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/gtls-controls.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
want="$*"
# Fields are separated by a tab in plants() but read with a separator the shell
# does not collapse: a tab is IFS whitespace, so two in a row (an empty field)
# would read as one and shift every field after it.
us=$(printf '\037')

# Which plants run, and which distinct tests they need.
plants | tr '\t' '\037' | while IFS="$us" read -r name file from to test filter mode expect; do
  if [ -n "$want" ] && ! echo " $want " | grep -q " $name "; then
    continue
  fi
  printf '%s\n' "$name$us$file$us$from$us$to$us$test$us${filter:-}$us${mode:-}$us${expect:-}"
done >"$scratch/selected"
count=$(grep -c . "$scratch/selected")
if [ "$count" -eq 0 ]; then
  echo "controls: no plant matches '$want'" >&2
  exit 1
fi

copy_tree
# One build of every test binary the selected plants run.
cut -d "$us" -f5 "$scratch/selected" | sort -u >"$scratch/binaries"
for b in $(cat "$scratch/binaries"); do
  if ! build_test "$b"; then
    echo "controls: the unplanted tree does not build $b, so nothing was measured" >&2
    grep -m5 "error" "$scratch/build.txt" >&2
    exit 1
  fi
done
mkdir -p "$scratch/src" "$scratch/obj"
(cd "$scratch/tree" && find build/linux/release/objects -name '*.o' ! -path '*/tests/*' -print0 \
    | xargs -0 -I{} cp -p --parents {} "$scratch/obj/")

# The unplanted run of each distinct test.
cut -d "$us" -f5-7 "$scratch/selected" | sort -u >"$scratch/tests"
: >"$scratch/bad-baselines"
while IFS="$us" read -r test filter mode; do
  if ! run_test "$test" "$filter" "$mode"; then
    printf '%s\n' "$test$us$filter$us$mode" >>"$scratch/bad-baselines"
    echo "controls: $test ${filter:+($filter) }${mode:+[$mode] }fails BEFORE any plant, so nothing was measured for it" >&2
    tail -5 "$scratch/out.txt" >&2
  fi
done <"$scratch/tests"

caught=0
survived=0
errors=0
while IFS="$us" read -r name file from to test filter mode expect; do
  if grep -qxF "$test$us$filter$us$mode" "$scratch/bad-baselines"; then
    errors=$((errors + 1))
    continue
  fi
  obj=$(object_of "$file")
  if [ ! -f "$scratch/src/$file" ]; then
    mkdir -p "$scratch/src/$(dirname "$file")"
    cp -p "$scratch/tree/$file" "$scratch/src/$file"
  fi
  if ! apply_plant "$file" "$from" "$to"; then
    echo "controls: $name: the plant did not apply" >&2
    errors=$((errors + 1))
    continue
  fi
  built=0
  build_test "$test" && built=1
  if [ "$built" -eq 1 ]; then
    run_test "$test" "$filter" "$mode"
    rc=$?
  fi
  # Put the source back, and the object it built from, newer than the archive
  # so the next relink takes it.
  cp -p "$scratch/src/$file" "$scratch/tree/$file"
  cp -p "$scratch/obj/$obj" "$scratch/tree/$obj"
  touch "$scratch/tree/$obj"
  if [ "$built" -ne 1 ]; then
    echo "controls: $name: the planted copy did not build, so nothing was measured" >&2
    grep -m3 "error" "$scratch/build.txt" >&2
    errors=$((errors + 1))
  elif [ "$rc" -eq 0 ]; then
    echo "controls: $name: $test still PASSES with the check removed" >&2
    survived=$((survived + 1))
  else
    verdict=$(classify "$rc" "${expect:-$filter}" "$mode" "$scratch/out.txt")
    if [ -n "${CONTROLS_VERBOSE:-}" ]; then
      grep -E "Failure|FAILED|Segmentation|Expected|Which is|actual" "$scratch/out.txt" | head -${CONTROLS_VERBOSE} >&2
    fi
    case "$verdict" in
      caught*)
        echo "controls: $name: $test fails with the check removed, and passes with it: ${verdict#caught }"
        caught=$((caught + 1)) ;;
      *)
        echo "controls: $name: ERROR, $test ${verdict#error }, so this is not a catch" >&2
        errors=$((errors + 1)) ;;
    esac
  fi
done <"$scratch/selected"

# The tree is back to the real source: rebuild what the last plants touched
# and run every distinct test once more. A restore that left a planted object
# behind would have made every plant after it measure the wrong thing.
for b in $(cat "$scratch/binaries"); do
  if ! build_test "$b"; then
    echo "controls: after the last plant the restored tree does not build $b" >&2
    errors=$((errors + 1))
  fi
done
while IFS="$us" read -r test filter mode; do
  if grep -qxF "$test$us$filter$us$mode" "$scratch/bad-baselines"; then
    continue
  fi
  if ! run_test "$test" "$filter" "$mode"; then
    echo "controls: $test ${filter:+($filter) }fails after the plants were put back, so the restore left one in" >&2
    errors=$((errors + 1))
  fi
done <"$scratch/tests"

end=$(date +%s)
echo "controls: $count plants: $caught caught, $survived SURVIVED, $errors ERROR, in $((end - start)) s"
[ "$survived" -eq 0 ] && [ "$errors" -eq 0 ]
