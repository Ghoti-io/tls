/**
 * @file
 *
 * Fuzz the status store's set with an OCSPResponse from the input, for the
 * revocation fixtures' certificates at clocks and policies the input picks.
 * See status_store_one in fuzz_common.h.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "fuzz_common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  return gtlsfuzz::status_store_one(data, size);
}
