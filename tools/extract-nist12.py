#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io TLS.
#
# Ghoti.io TLS is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Extract NIST's TLS 1.2 key-derivation known answers into vector files.

Reads two sources, pinned by SHA-256 here and in tools/fetch.sh:

  tests/data/nist12/tls.rsp       CAVP, SP 800-135 TLS KDF component test
                                  (the member of tls.zip of that name)
  tests/data/nist12/rfc7627.json  ACVP-Server, TLS-v1.2-KDF-RFC7627,
                                  internalProjection.json

and writes

  tests/data/nist12/cavp-tls12.vec  the TLS 1.2 SHA-256 and SHA-384 groups
  tests/data/nist12/acvp-ems.vec    the SHA2-256 and SHA2-384 groups

Every value is a hex field the source gives; none is typed. A case is named
`<hash>-<id>` (sha256 or sha384, then the source's own case identifier), and
each line is `<case>.<field> <hex>`, the field named as the source names it.
The header says how many cases were written and how many were skipped, and
why: the PRF of TLS 1.0 and 1.1 (MD5 and SHA-1) is not TLS 1.2's, and no
suite here uses SHA-512.

  python3 tools/extract-nist12.py          write the files
  python3 tools/extract-nist12.py --check  fail if a file would change
"""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "tests" / "data" / "nist12"

CAVP_URL = ("https://csrc.nist.gov/CSRC/media/Projects/"
            "Cryptographic-Algorithm-Validation-Program/documents/components/"
            "800-135testvectors/tls.zip")
CAVP_ZIP_PIN = "5944b3affa6bfccd1fc4b2876ab273526910447aa754effae0db9fe7c8412793"
CAVP_RSP_PIN = "006e47616f4dd6a783d549f917a48cf16eabf873973f2e2ad747ad866239154e"
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_URL = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/%s/"
            "gen-val/json-files/TLS-v1.2-KDF-RFC7627/internalProjection.json"
            % ACVP_COMMIT)
ACVP_PIN = "1e07e391505f5ffd8ae3a2f533f56ba516e5a73ee39f8fcc51b7b408fe88a016"

CAVP_FIELDS = ("pre_master_secret", "serverHello_random", "clientHello_random",
               "server_random", "client_random", "master_secret", "key_block")
ACVP_FIELDS = ("preMasterSecret", "sessionHash", "clientRandom", "serverRandom",
               "masterSecret", "keyBlock")

CAVP_KEPT = {"TLS 1.2, SHA-256": "sha256", "TLS 1.2, SHA-384": "sha384"}
CAVP_SKIPPED = {
    "TLS 1.0/1.1": "the TLS 1.0 and 1.1 PRF (MD5 and SHA-1) is not TLS 1.2's",
    "TLS 1.2, SHA-512": "no TLS 1.2 suite built here uses SHA-512",
}
ACVP_KEPT = {"SHA2-256": "sha256", "SHA2-384": "sha384"}
ACVP_SKIPPED = {"SHA2-512": "no TLS 1.2 suite built here uses SHA-512"}

HEX = re.compile(r"^[0-9a-f]+$")


def fail(message):
    print("extract-nist12: %s" % message, file=sys.stderr)
    sys.exit(1)


def pinned(path, pin):
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != pin:
        fail("%s has sha256 %s, the pin says %s" % (path, got, pin))
    return data


def hexfield(case, field, value):
    value = value.lower()
    if not value or len(value) % 2 or not HEX.match(value):
        fail("%s: %s is not hex: %r" % (case, field, value))
    return value


def cavp(data):
    """(lines, kept per hash, skipped per section) from tls.rsp."""
    section = None
    count = None
    fields = {}
    lines = []
    kept = {}
    skipped = {}

    def close():
        nonlocal count, fields
        if count is None:
            return
        if section in CAVP_KEPT:
            case = "%s-%s" % (CAVP_KEPT[section], count)
            missing = [f for f in CAVP_FIELDS if f not in fields]
            extra = [f for f in fields if f not in CAVP_FIELDS]
            if missing or extra:
                fail("%s: fields missing %s, unknown %s" % (case, missing, extra))
            for f in CAVP_FIELDS:
                lines.append("%s.%s %s" % (case, f, hexfield(case, f, fields[f])))
            kept[section] = kept.get(section, 0) + 1
        elif section in CAVP_SKIPPED:
            skipped[section] = skipped.get(section, 0) + 1
        else:
            fail("a case in section [%s], which this script does not know" % section)
        count = None
        fields = {}

    for raw in data.decode("ascii").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^\[(.*)\]$", line)
        if m:
            text = m.group(1)
            if "=" not in text:
                close()
                section = text
            continue
        m = re.match(r"^(\w+) = (\S+)$", line)
        if not m:
            fail("a line this script does not read: %r" % line)
        key, value = m.group(1), m.group(2)
        if key == "COUNT":
            close()
            count = value
        else:
            if count is None:
                fail("%s outside a case" % key)
            if key in fields:
                fail("%s twice in one case" % key)
            fields[key] = value
    close()
    return lines, kept, skipped


def acvp(data):
    doc = json.loads(data.decode("utf-8"))
    if doc.get("algorithm") != "TLS-v1.2" or doc.get("revision") != "RFC7627":
        fail("rfc7627.json is not the TLS-v1.2 RFC7627 set")
    lines = []
    kept = {}
    skipped = {}
    for group in doc["testGroups"]:
        alg = group["hashAlg"]
        if group.get("tlsVersion") != "v1.2_ems":
            fail("group %s has tlsVersion %r" % (group["tgId"], group.get("tlsVersion")))
        if alg in ACVP_SKIPPED:
            skipped[alg] = skipped.get(alg, 0) + len(group["tests"])
            continue
        if alg not in ACVP_KEPT:
            fail("group %s uses %s, which this script does not know" % (group["tgId"], alg))
        for test in group["tests"]:
            case = "%s-tg%d-tc%d" % (ACVP_KEPT[alg], group["tgId"], test["tcId"])
            for f in ACVP_FIELDS:
                if f not in test:
                    fail("%s has no %s" % (case, f))
                lines.append("%s.%s %s" % (case, f, hexfield(case, f, test[f])))
            if len(test["keyBlock"]) * 4 != group["keyBlockLength"]:
                fail("%s: keyBlock is not keyBlockLength bits" % case)
            kept[alg] = kept.get(alg, 0) + 1
    return lines, kept, skipped


def render(title, sources, lines, kept, skipped, reasons):
    cases = sum(kept.values())
    out = ["# %s" % title]
    out += ["# Source: %s" % s for s in sources]
    out += [
        "# Written by tools/extract-nist12.py; do not edit. Each line is",
        "# <case>.<field> and the hex the source gives for it.",
        "# cases: %d" % cases,
    ]
    for name in sorted(kept):
        out.append("# kept: %d cases of %s" % (kept[name], name))
    for name in sorted(skipped):
        out.append("# skipped: %d cases of %s, because %s" % (skipped[name], name, reasons[name]))
    names = set()
    for line in lines:
        key = line.split(" ", 1)[0]
        if key in names:
            fail("duplicate vector name %s" % key)
        names.add(key)
    return "\n".join(out + lines) + "\n"


def main():
    check = "--check" in sys.argv
    rsp = pinned(DIR / "tls.rsp", CAVP_RSP_PIN)
    ems = pinned(DIR / "rfc7627.json", ACVP_PIN)
    outputs = {}

    lines, kept, skipped = cavp(rsp)
    if sorted(kept) != sorted(CAVP_KEPT) or sorted(skipped) != sorted(CAVP_SKIPPED):
        fail("tls.rsp does not have the sections this script expects")
    outputs[DIR / "cavp-tls12.vec"] = render(
        "NIST CAVP SP 800-135 TLS KDF known answers, TLS 1.2 with SHA-256 and SHA-384",
        ["%s (sha256 %s)," % (CAVP_URL, CAVP_ZIP_PIN),
         "member tls.rsp, sha256 %s." % CAVP_RSP_PIN],
        lines, kept, skipped, CAVP_SKIPPED)

    lines, kept, skipped = acvp(ems)
    if sorted(kept) != sorted(ACVP_KEPT) or sorted(skipped) != sorted(ACVP_SKIPPED):
        fail("rfc7627.json does not have the groups this script expects")
    outputs[DIR / "acvp-ems.vec"] = render(
        "NIST ACVP TLS-v1.2-KDF-RFC7627 (extended master secret) known answers, SHA2-256 and SHA2-384",
        ["%s," % ACVP_URL, "sha256 %s." % ACVP_PIN],
        lines, kept, skipped, ACVP_SKIPPED)

    bad = 0
    for path, text in outputs.items():
        if check:
            if not path.is_file() or path.read_text(encoding="ascii") != text:
                print("extract-nist12: %s differs from what the pinned source yields" %
                      path.relative_to(ROOT), file=sys.stderr)
                bad = 1
        else:
            path.write_text(text, encoding="ascii")
    return bad


if __name__ == "__main__":
    sys.exit(main())
