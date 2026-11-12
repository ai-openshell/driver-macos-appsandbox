// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <stdio.h>
#include "../src/native_launch_proof.h"

/* Both languages read the same canonical fixture. These assertions detect
 * shifted offsets or accidental native-struct/endian decoding in either side. */
int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *file = fopen(argv[1], "rb");
    assert(file != NULL);
    unsigned char bytes[NATIVE_PROOF_SIZE];
    assert(fread(bytes, 1, sizeof(bytes), file) == sizeof(bytes));
    assert(fgetc(file) == EOF);
    assert(fclose(file) == 0);
    assert(native_proof_record_valid(bytes));
    assert(native_proof_u32(bytes, NATIVE_PROOF_SUPERVISOR_PID) == 12345);
    assert(native_proof_u32(bytes, NATIVE_PROOF_UID) == 62001);
    assert(native_proof_u64(bytes, NATIVE_PROOF_SUPERVISOR_BIRTH) == UINT64_C(1700000000123456));
    assert(native_proof_u32(bytes, NATIVE_PROOF_HELPER_TOKEN + 28) == UINT32_C(0x10203047));
    assert(bytes[NATIVE_PROOF_RUNNER_HASH] == 0x31);
    assert(bytes[NATIVE_PROOF_INHERIT_HASH] == 0x32);
    assert(bytes[NATIVE_PROOF_CAPABILITIES_HASH] == 0x33);
    assert(bytes[NATIVE_PROOF_SUPERVISOR_HASH] == 0x34);
    assert(bytes[NATIVE_PROOF_NATIVE_CAPABILITIES_HASH] == 0x35);
    assert(bytes[NATIVE_PROOF_SUPERVISOR_PATH] == 0x36);
    char hex[65];
    native_proof_hex(bytes + NATIVE_PROOF_DESCRIPTOR, 32, hex);
    assert(strcmp(hex, "1111111111111111111111111111111111111111111111111111111111111111") == 0);
    bytes[NATIVE_PROOF_RESERVED] = 1;
    assert(!native_proof_record_valid(bytes));
    bytes[NATIVE_PROOF_RESERVED] = 0;
    bytes[8] = 1;
    assert(!native_proof_record_valid(bytes));
    bytes[8] = 2;
    bytes[NATIVE_PROOF_ENDPOINT] = 0;
    assert(!native_proof_record_valid(bytes));
    return 0;
}
