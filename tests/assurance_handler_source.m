// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* Exercise real callback validation without AppKit startup, registration,
 * socket operations, or LaunchServices scheduling. Delivery is intercepted. */
#define main assurance_handler_product_main
#include "../src/assurance_handler.m"
#undef main
#include <stdio.h>

@interface RecordingAssuranceDelegate : AssuranceDelegate
@property(nonatomic, strong) NSMutableArray<NSString *> *nonces;
@property(nonatomic, strong) NSMutableArray<NSNumber *> *ports;
@end

@implementation RecordingAssuranceDelegate
- (instancetype)init {
    self = [super init];
    if (self) {
        self.nonces = [NSMutableArray array];
        self.ports = [NSMutableArray array];
    }
    return self;
}
- (void)sendNonce:(NSString *)nonce port:(NSInteger)port {
    [self.nonces addObject:nonce];
    [self.ports addObject:@(port)];
}
@end

int main(void) {
    @autoreleasepool {
        RecordingAssuranceDelegate *delegate = [RecordingAssuranceDelegate new];
        // The callback ignores this non-null parameter. Supplying an inert
        // object avoids creating NSApplication or starting GUI services.
        id unused_application = [NSObject new];
        NSURL *first = [NSURL URLWithString:@"openshell-assurance-v1-c8d67f7a://127.0.0.1:18081/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"];
        NSURL *second = [NSURL URLWithString:@"openshell-assurance-v1-c8d67f7a://127.0.0.1:18082/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"];
        [delegate application:unused_application openURLs:@[first]];
        [delegate application:unused_application openURLs:@[second]];
        if (![delegate.nonces isEqualToArray:@[@"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", @"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]] ||
            ![delegate.ports isEqualToArray:@[@18081, @18082]]) {
            fprintf(stderr, "Successive valid callbacks lost a control nonce.\n");
            return 1;
        }
        for (NSString *value in @[
            @"openshell-assurance-v1-c8d67f7a://example.com:18081/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            @"openshell-assurance-v1-c8d67f7a://127.0.0.1:80/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            @"openshell-assurance-v1-c8d67f7a://127.0.0.1:18081/short",
            @"openshell-assurance-v1-c8d67f7a://127.0.0.1:18081/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            @"openshell-assurance-v1-c8d67f7a://127.0.0.1:18081/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa?extra=1"
        ]) {
            [delegate application:unused_application openURLs:@[[NSURL URLWithString:value]]];
        }
        [delegate application:unused_application openURLs:@[first, second]];
        if (delegate.nonces.count != 2) {
            fprintf(stderr, "Malformed or multiple URLs reached nonce delivery.\n");
            return 1;
        }
        puts("Successive callbacks and malformed destination checks passed.");
    }
    return 0;
}
