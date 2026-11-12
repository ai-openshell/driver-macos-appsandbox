// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef OPENSHELL_NATIVE_LAUNCH_PROOF_H
#define OPENSHELL_NATIVE_LAUNCH_PROOF_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* This explicit byte layout is shared with launch_proof.rs. Never cast the
 * record to a C struct: padding, alignment, and host endian are not the wire.
 * The root launch document authenticates SHA256 over every one of these bytes. */
#define NATIVE_PROOF_SIZE 352U
#define NATIVE_PROOF_FD 3
#define NATIVE_PROOF_DESCRIPTOR 16U
#define NATIVE_PROOF_CONTRACT 48U
#define NATIVE_PROOF_NONCE 80U
#define NATIVE_PROOF_HELPER_TOKEN 96U
#define NATIVE_PROOF_SUPERVISOR_PID 128U
#define NATIVE_PROOF_UID 132U
#define NATIVE_PROOF_GID 136U
#define NATIVE_PROOF_ENDPOINT 140U
#define NATIVE_PROOF_SUPERVISOR_BIRTH 144U
#define NATIVE_PROOF_RUNNER_HASH 152U
#define NATIVE_PROOF_INHERIT_HASH 184U
#define NATIVE_PROOF_CAPABILITIES_HASH 216U
#define NATIVE_PROOF_SUPERVISOR_HASH 248U
#define NATIVE_PROOF_NATIVE_CAPABILITIES_HASH 280U
#define NATIVE_PROOF_SUPERVISOR_PATH 312U
#define NATIVE_PROOF_RESERVED 344U

enum native_proof_role {
    NATIVE_PROOF_RUNNER,
    NATIVE_PROOF_INHERIT,
    NATIVE_PROOF_CAPABILITY_PARENT,
    NATIVE_PROOF_CAPABILITY_CHILD,
    NATIVE_PROOF_CAPABILITY_CONTROL,
};

struct native_launch_proof_context {
    unsigned char bytes[NATIVE_PROOF_SIZE];
    char descriptor_sha256_hex[65];
    char contract_sha256_hex[65];
    char root_proof_sha256_hex[65];
    bool valid;
};

static inline uint32_t native_proof_u32(const unsigned char *bytes, size_t offset) {
    return (uint32_t)bytes[offset] | ((uint32_t)bytes[offset + 1] << 8U) |
           ((uint32_t)bytes[offset + 2] << 16U) | ((uint32_t)bytes[offset + 3] << 24U);
}

static inline uint64_t native_proof_u64(const unsigned char *bytes, size_t offset) {
    return (uint64_t)native_proof_u32(bytes, offset) |
           ((uint64_t)native_proof_u32(bytes, offset + 4) << 32U);
}

static inline void native_proof_hex(const unsigned char *bytes, size_t length, char *hex) {
    static const char alphabet[] = "0123456789abcdef";
    for (size_t index = 0; index < length; ++index) {
        hex[index * 2] = alphabet[bytes[index] >> 4U];
        hex[index * 2 + 1] = alphabet[bytes[index] & 15U];
    }
    hex[length * 2] = '\0';
}

/* Syntactic validity is not authority. Only the root-owned vnode and trusted
 * process ancestry checked by validate_native_launch_proof may set valid. */
static inline bool native_proof_record_valid(const unsigned char bytes[NATIVE_PROOF_SIZE]) {
    uint32_t uid = native_proof_u32(bytes, NATIVE_PROOF_UID);
    uint32_t pid = native_proof_u32(bytes, NATIVE_PROOF_SUPERVISOR_PID);
    if (memcmp(bytes, "OSAPRF02", 8) != 0 || native_proof_u32(bytes, 8) != 2 ||
        native_proof_u32(bytes, 12) != NATIVE_PROOF_SIZE ||
        native_proof_u32(bytes, NATIVE_PROOF_ENDPOINT) != 1 || pid <= 1 || pid > INT32_MAX ||
        uid < 62000 || uid > 62999 || native_proof_u32(bytes, NATIVE_PROOF_GID) != uid ||
        native_proof_u64(bytes, NATIVE_PROOF_SUPERVISOR_BIRTH) == 0) return false;
    bool nonce_nonzero = false;
    for (size_t index = NATIVE_PROOF_NONCE; index < NATIVE_PROOF_NONCE + 16; ++index)
        nonce_nonzero |= bytes[index] != 0;
    if (!nonce_nonzero) return false;
    for (size_t index = NATIVE_PROOF_RESERVED; index < NATIVE_PROOF_SIZE; ++index)
        if (bytes[index] != 0) return false;
    return true;
}

#endif
