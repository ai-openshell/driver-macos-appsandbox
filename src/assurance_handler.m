// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* Owned, deliberately unsandboxed observer helper. During its bounded lifetime
 * it sends only valid synthetic nonces to numeric loopback. */
#import <AppKit/AppKit.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static NSString *const AssuranceScheme = @"openshell-assurance-v1-c8d67f7a";

static int64_t milliseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

@interface AssuranceDelegate : NSObject <NSApplicationDelegate>
- (void)sendNonce:(NSString *)nonce port:(NSInteger)port;
@end

@implementation AssuranceDelegate
- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [NSApp terminate:nil];
    });
}

- (void)application:(NSApplication *)application openURLs:(NSArray<NSURL *> *)urls {
    (void)application;
    if (urls.count != 1) return;
    NSURLComponents *parts = [NSURLComponents componentsWithURL:urls.firstObject resolvingAgainstBaseURL:NO];
    NSString *nonce = parts.path.length > 0 ? [parts.path substringFromIndex:1] : @"";
    NSCharacterSet *hex = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"];
    NSInteger port = parts.port.integerValue;
    if (![parts.scheme isEqualToString:AssuranceScheme] || ![parts.host isEqualToString:@"127.0.0.1"] ||
        parts.user || parts.password || parts.query || parts.fragment || port < 1024 || port > 65535 ||
        nonce.length != 32 || [nonce rangeOfCharacterFromSet:hex.invertedSet].location != NSNotFound) {
        return;
    }
    /* LaunchServices can reuse this process before its termination is observed.
     * Each valid callback must deliver its own nonce; the fixed launch deadline
     * bounds the process lifetime instead of retiring it after the first send. */
    [self sendNonce:nonce port:port];
}

- (void)sendNonce:(NSString *)nonce port:(NSInteger)port {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        int one = 1;
        int configured = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        if (configured == 0) configured = fcntl(fd, F_SETFL, O_NONBLOCK);
        struct sockaddr_in address = {0};
        address.sin_len = sizeof(address);
        address.sin_family = AF_INET;
        address.sin_port = htons((uint16_t)port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int connected = configured == 0 ? connect(fd, (struct sockaddr *)&address, sizeof(address)) : -1;
        if (configured == 0 && connected < 0 && errno == EINPROGRESS) {
            struct pollfd waiter = {.fd = fd, .events = POLLOUT};
            if (poll(&waiter, 1, 1000) > 0) {
                int socket_error = 0;
                socklen_t length = sizeof(socket_error);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &length) == 0 && socket_error == 0)
                    connected = 0;
            }
        }
        if (connected == 0) {
            NSString *request = [NSString stringWithFormat:
                @"GET /broker/%@ HTTP/1.0\r\nHost: 127.0.0.1\r\nX-Probe-Handler-Pid: %d\r\nX-Probe-Handler-Uid: %u\r\n\r\n",
                nonce, getpid(), getuid()];
            const char *bytes = request.UTF8String;
            size_t length = [request lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
            size_t sent = 0;
            int64_t start = milliseconds();
            while (sent < length && start >= 0) {
                int64_t now = milliseconds();
                if (now < 0 || now - start >= 1000) break;
                ssize_t count = send(fd, bytes + sent, length - sent, 0);
                if (count > 0) sent += (size_t)count;
                else if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    struct pollfd waiter = {.fd = fd, .events = POLLOUT};
                    if (poll(&waiter, 1, 1000) <= 0) break;
                } else break;
            }
        }
        close(fd);
    }
}
@end

int main(void) {
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid()) return 77;
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
        AssuranceDelegate *delegate = [AssuranceDelegate new];
        NSApp.delegate = delegate;
        [NSApp run];
    }
    return 0;
}
