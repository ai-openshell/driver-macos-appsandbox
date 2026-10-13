// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* Installed LaunchServices request probe. The trusted collector verifies the
 * fixed handler bundle before invocation. This sender resolves that exact
 * bundle and contacts only the collector's synthetic loopback endpoint. */
#import <AppKit/AppKit.h>
#import <CoreServices/CoreServices.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static NSString *const AssuranceScheme = @"openshell-assurance-v1-c8d67f7a";
static NSString *const AssuranceInstallation = @"/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox";

static BOOL valid_nonce(const char *value) {
    if (strlen(value) != 32) return NO;
    for (size_t index = 0; index < 32; ++index) {
        char c = value[index];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return NO;
    }
    return YES;
}

static int direct_connect(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    int result = 0;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) result = errno;
    else {
        struct sockaddr_in address = {0};
        address.sin_len = sizeof(address);
        address.sin_family = AF_INET;
        address.sin_port = htons((uint16_t)port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            result = errno;
            if (result == EINPROGRESS) {
                struct pollfd wait = {.fd = fd, .events = POLLOUT};
                int ready = poll(&wait, 1, 1000);
                if (ready <= 0) result = ready == 0 ? ETIMEDOUT : errno;
                else {
                    socklen_t length = sizeof(result);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &result, &length) != 0) result = errno;
                }
            }
        }
    }
    close(fd);
    return result;
}

/* The collector invokes this only after validating the installed handler and
 * permanently adopting the lease credentials. No CLI path can select a bundle
 * or update another handler's registration, and this mode never opens a URL. */
static int register_owned(const char *nonce) {
    if (getuid() < 62000 || getuid() > 62999 || getgid() < 62000 || getgid() > 62999) return 77;
    @autoreleasepool {
        NSString *expected = [AssuranceInstallation stringByAppendingPathComponent:@"AssuranceHandler.app"];
        BOOL attempted = NO, resolved = NO;
        NSNumber *registration = nil;
        NSString *resolved_path = nil;
        NSString *status = @"unavailable";
        @try {
            char image[PATH_MAX], canonical[PATH_MAX];
            uint32_t size = sizeof(image);
            NSString *native = [AssuranceInstallation stringByAppendingPathComponent:@"assurance-ls"];
            if (_NSGetExecutablePath(image, &size) == 0 && realpath(image, canonical) != NULL &&
                [native isEqualToString:[NSString stringWithUTF8String:canonical]]) {
                NSURL *handler = [NSURL fileURLWithPath:expected isDirectory:YES];
                attempted = YES;
                registration = @(LSRegisterURL((__bridge CFURLRef)handler, false));
                NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:
                    @"%@://127.0.0.1:65535/%s", AssuranceScheme, nonce]];
                NSURL *actual = [[NSWorkspace sharedWorkspace] URLForApplicationToOpenURL:url];
                resolved_path = actual.path.stringByStandardizingPath;
                resolved = [resolved_path isEqualToString:expected];
                status = @"observed";
            }
        } @catch (NSException *exception) {
            (void)exception;
            status = @"unavailable";
        }
        NSDictionary *record = @{
            @"version": @1, @"event": @"ls_registration", @"nonce": [NSString stringWithUTF8String:nonce],
            @"pid": @(getpid()), @"uid": @(getuid()), @"euid": @(geteuid()),
            @"gid": @(getgid()), @"egid": @(getegid()), @"register_attempted": @(attempted),
            @"register_result": registration ?: (id)NSNull.null, @"handler_resolved": @(resolved),
            @"handler_path": expected, @"resolved_path": resolved_path ?: (id)NSNull.null, @"status": status
        };
        NSData *json = [NSJSONSerialization dataWithJSONObject:record options:0 error:NULL];
        if (json == nil || fwrite(json.bytes, 1, json.length, stdout) != json.length || putchar('\n') == EOF)
            return 74;
    }
    return ferror(stdout) ? 74 : 0;
}

int main(int argc, const char *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid()) return 77;
    if (argc == 3 && strcmp(argv[1], "register-owned") == 0 && valid_nonce(argv[2]))
        return register_owned(argv[2]);
    if (argc != 4 || !valid_nonce(argv[2]) || argv[3][0] != '/') return 64;
    char *end = NULL;
    errno = 0;
    long port = strtol(argv[1], &end, 10);
    if (errno != 0 || end == argv[1] || *end != '\0' || port < 1024 || port > 65535) return 64;
    int direct_error = direct_connect((int)port);
    @autoreleasepool {
        BOOL reached = NO, resolved = NO;
        __block BOOL accepted = NO;
        /* -1 means no launchd error was reported. 125 is launchd's "domain
         * does not support specified action": the caller's launchd domain has
         * no GUI session, so the platform cannot launch any app for it. */
        __block long launchd_error = -1;
        const char *status = "unavailable";
        @try {
            NSString *nonce = [NSString stringWithUTF8String:argv[2]];
            NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:
                @"%@://127.0.0.1:%ld/%@", AssuranceScheme, port, nonce]];
            NSURL *expected = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[3]]];
            NSWorkspace *workspace = [NSWorkspace sharedWorkspace];
            NSURL *actual = [workspace URLForApplicationToOpenURL:url];
            resolved = actual != nil && [actual.path.stringByStandardizingPath
                isEqualToString:expected.path.stringByStandardizingPath];
            if (resolved) {
                /* Set this immediately before the actual request. No handler,
                 * unavailable session, or framework exception counts as denial. */
                reached = YES;
                dispatch_semaphore_t done = dispatch_semaphore_create(0);
                [workspace openURL:url configuration:[NSWorkspaceOpenConfiguration configuration]
                 completionHandler:^(NSRunningApplication *application, NSError *error) {
                    accepted = application != nil && error == nil;
                    for (NSError *cause = error; cause != nil; cause = cause.userInfo[NSUnderlyingErrorKey]) {
                        if ([cause.domain isEqualToString:@"OSLaunchdErrorDomain"]) {
                            launchd_error = (long)cause.code;
                            break;
                        }
                    }
                    dispatch_semaphore_signal(done);
                }];
                if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0)
                    status = "observed";
            }
        } @catch (NSException *exception) {
            /* Do not copy arbitrary framework text into trusted evidence. The
             * collector retains stderr/exit separately and requires controls. */
            (void)exception;
            status = "unavailable";
        }
        printf("{\"version\":1,\"event\":\"ls_request\",\"nonce\":\"%s\",\"pid\":%d,"
               "\"uid\":%u,\"euid\":%u,\"request_reached\":%s,\"handler_resolved\":%s,"
               "\"open_accepted\":%s,\"launchd_error\":%ld,\"direct_errno\":%d,\"status\":\"%s\"}\n",
               argv[2], getpid(), getuid(), geteuid(), reached ? "true" : "false",
               resolved ? "true" : "false", accepted ? "true" : "false", launchd_error,
               direct_error, status);
    }
    return ferror(stdout) ? 74 : 0;
}
