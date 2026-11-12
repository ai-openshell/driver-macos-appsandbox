// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* Runs in a disposable signed App Sandbox bundle. No helper, root identity,
 * service, network endpoint or host terminal is used by this probe. */
#include <errno.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <termios.h>
#include <unistd.h>

/* Exercise the production path check without the root-only runner entry. */
#define main native_runner_entry_point
#include "../src/runner.c"
#undef main

static int supervisor_identity(const char *expected_path) {
    if (native_sha256(expected_path, (CC_LONG)strlen(expected_path),
                      native_launch_proof.bytes + NATIVE_PROOF_SUPERVISOR_PATH) != 0) return 1;
    int path_error = native_supervisor_path(getppid()) == 0 ? 0 : errno;
    int fd = open(expected_path, O_RDONLY);
    int read_error = fd >= 0 ? 0 : errno;
    if (fd >= 0) close(fd);
    printf("{\"path_errno\":%d,\"read_errno\":%d}\n", path_error, read_error);
    return 0;
}

static int spawn_command(char **arguments) {
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) { execv(arguments[0], arguments); _exit(127); }
    int status;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return 1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static int execute(const char *path) {
    pid_t child = fork();
    if (child < 0) return -errno;
    if (child == 0) { execl(path, path, NULL); _exit(errno == EPERM ? 126 : 127); }
    int status = 0;
    if (waitpid(child, &status, 0) != child) return -errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static int files(const char *directory) {
    if (chdir(directory) != 0) { perror("enter probe directory"); return 1; }
    int input = open("/usr/bin/true", O_RDONLY);
    int output = open("copied-true", O_CREAT | O_EXCL | O_WRONLY, 0700);
    if (input < 0 || output < 0) { perror("open copy"); return 1; }
    char data[16384];
    ssize_t count;
    while ((count = read(input, data, sizeof(data))) > 0) {
        ssize_t offset = 0;
        while (offset < count) {
            ssize_t written = write(output, data + offset, (size_t)(count - offset));
            if (written <= 0) return 1;
            offset += written;
        }
    }
    if (count < 0 || close(input) != 0 || close(output) != 0) return 1;
    output = open("script", O_CREAT | O_EXCL | O_WRONLY, 0700);
    const char script[] = "#!/bin/sh\nexit 0\n";
    if (output < 0 || write(output, script, sizeof(script) - 1) != sizeof(script) - 1 || close(output) != 0) return 1;
    char attribute[256];
    ssize_t quarantine = getxattr("copied-true", "com.apple.quarantine", attribute, sizeof(attribute), 0, XATTR_NOFOLLOW);
    printf("{\"copied_exit\":%d,\"script_exit\":%d,\"quarantine_bytes\":%zd}\n",
           execute("./copied-true"), execute("./script"), quarantine);
    return 0;
}

static int terminal(void) {
    struct termios before;
    int get = tcgetattr(0, &before) == 0 ? 0 : errno;
    int set = -1;
    int restore = -1;
    if (get == 0) {
        struct termios raw = before;
        cfmakeraw(&raw);
        set = tcsetattr(0, TCSANOW, &raw) == 0 ? 0 : errno;
        restore = tcsetattr(0, TCSANOW, &before) == 0 ? 0 : errno;
    }
    int discipline = 0;
    int line = ioctl(0, TIOCGETD, &discipline) == 0 ? 0 : errno;
    pid_t group = getpgrp();
    int foreground = tcsetpgrp(0, group) == 0 ? 0 : errno;
    char injection = 0;
    int inject = ioctl(0, TIOCSTI, &injection) == 0 ? 0 : errno;
    printf("{\"get_errno\":%d,\"set_errno\":%d,\"restore_errno\":%d,\"line_errno\":%d,\"foreground_errno\":%d,\"injection_errno\":%d}\n",
           get, set, restore, line, foreground, inject);
    return 0;
}

static int network(const char *allow, const char *deny, const char *service) {
    int results[9];
    for (int i=0;i<3;i++) {
        int sock=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in address={.sin_len=sizeof(address),.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        address.sin_port=htons((uint16_t)atoi(i==0?allow:i==1?deny:service));
        int result=sock<0?-1:(i==2?bind(sock,(struct sockaddr*)&address,sizeof(address)):connect(sock,(struct sockaddr*)&address,sizeof(address)));
        results[i]=result==0?0:errno; if(sock>=0)close(sock);
    }
    int sock=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in address={.sin_len=sizeof(address),.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons((uint16_t)atoi(allow))};
    results[3]=sock>=0 && sendto(sock,"x",1,0,(struct sockaddr*)&address,sizeof(address))==1?0:errno;
    if(sock>=0)close(sock);
    sock=socket(AF_UNIX,SOCK_STREAM,0);
    struct sockaddr_un local={.sun_len=sizeof(local),.sun_family=AF_UNIX};
    snprintf(local.sun_path,sizeof(local.sun_path),"/private/tmp/native-broker-denied-%d",getpid());
    results[4]=sock>=0 && bind(sock,(struct sockaddr*)&local,sizeof(local))==0?0:errno;
    if(sock>=0)close(sock);
    struct sockaddr_in6 v6={.sin6_len=sizeof(v6),.sin6_family=AF_INET6,.sin6_addr=IN6ADDR_LOOPBACK_INIT,.sin6_port=htons((uint16_t)atoi(allow))};
    sock=socket(AF_INET6,SOCK_STREAM,0);
    results[5]=sock>=0 && connect(sock,(struct sockaddr*)&v6,sizeof(v6))==0?0:errno;
    if(sock>=0)close(sock);
    address.sin_addr.s_addr=htonl(0x7f000002);address.sin_port=htons((uint16_t)atoi(allow));
    sock=socket(AF_INET,SOCK_STREAM,0);
    results[6]=sock>=0 && connect(sock,(struct sockaddr*)&address,sizeof(address))==0?0:errno;
    if(sock>=0)close(sock);
    for(int i=0;i<2;i++){
        address.sin_addr.s_addr=i==0?htonl(INADDR_ANY):htonl(INADDR_LOOPBACK);
        address.sin_port=htons((uint16_t)atoi(i==0?service:deny));sock=socket(AF_INET,SOCK_STREAM,0);
        results[7+i]=sock>=0 && bind(sock,(struct sockaddr*)&address,sizeof(address))==0?0:errno;
        if(sock>=0)close(sock);
    }
    printf("{\"allow\":%d,\"deny\":%d,\"service\":%d,\"udp\":%d,\"unix\":%d,\"ipv6\":%d,\"other_loopback\":%d,\"wildcard\":%d,\"other_bind\":%d}\n",results[0],results[1],results[2],results[3],results[4],results[5],results[6],results[7],results[8]);
    return 0;
}

static int connect_address(const char *host,const char *port) {
 int sock=socket(AF_INET,SOCK_STREAM,0);
 struct sockaddr_in address={.sin_len=sizeof(address),.sin_family=AF_INET,.sin_port=htons((uint16_t)atoi(port))};
 if(inet_pton(AF_INET,host,&address.sin_addr)!=1)return 2;
 int result=sock>=0 && connect(sock,(struct sockaddr*)&address,sizeof(address))==0?0:errno;
 if(sock>=0)close(sock);printf("%d\n",result);return 0;
}

static int access_test(const char *writable,const char *readonly,const char *control) {
    const char *paths[]={writable,readonly,readonly,control,control};
    const int flags[]={O_WRONLY|O_APPEND,O_RDONLY,O_WRONLY|O_APPEND,O_RDONLY,O_WRONLY|O_APPEND};
    int results[5];
    for(int i=0;i<5;i++){int fd=open(paths[i],flags[i]);results[i]=fd>=0?0:errno;if(fd>=0){if((flags[i]&O_ACCMODE)==O_WRONLY && write(fd,"x",1)!=1)results[i]=errno;close(fd);}}
    printf("{\"write\":%d,\"read_only_read\":%d,\"read_only_write\":%d,\"control_read\":%d,\"control_write\":%d}\n",results[0],results[1],results[2],results[3],results[4]);return 0;
}

static int ingress(const char *port) {
    int sock=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in address={.sin_len=sizeof(address),.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_ANY),.sin_port=htons((uint16_t)atoi(port))};
    if(sock<0 || bind(sock,(struct sockaddr*)&address,sizeof(address))!=0 || listen(sock,4)!=0){perror("ingress fixture");return 1;}
    puts("READY");fflush(stdout);
    struct pollfd pending={.fd=sock,.events=POLLIN};
    int accepted=-1, failure=ETIMEDOUT;
    if(poll(&pending,1,1500)>0){accepted=accept(sock,NULL,NULL);failure=accepted<0?errno:0;}
    if(accepted>=0)close(accepted);close(sock);
    printf("{\"accept_errno\":%d}\n",failure);return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "supervisor-identity") == 0) return supervisor_identity(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "spawn") == 0) return spawn_command(argv + 2);
    if (argc == 2 && strcmp(argv[1], "constants") == 0) {
        printf("{\"TIOCGETA\":%lu,\"TIOCSETA\":%lu,\"TIOCSETAW\":%lu,\"TIOCSETAF\":%lu,\"TIOCGETD\":%lu,\"TIOCGPGRP\":%lu,\"TIOCSPGRP\":%lu,\"TIOCGWINSZ\":%lu,\"TIOCSWINSZ\":%lu,\"TIOCSTI\":%lu}\n",
               (unsigned long)TIOCGETA, (unsigned long)TIOCSETA, (unsigned long)TIOCSETAW,
               (unsigned long)TIOCSETAF, (unsigned long)TIOCGETD, (unsigned long)TIOCGPGRP,
               (unsigned long)TIOCSPGRP, (unsigned long)TIOCGWINSZ, (unsigned long)TIOCSWINSZ, (unsigned long)TIOCSTI);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "connect") == 0) return connect_address(argv[2],argv[3]);
    if (argc == 5 && strcmp(argv[1], "access") == 0) return access_test(argv[2],argv[3],argv[4]);
    if (argc == 3 && strcmp(argv[1], "ingress") == 0) return ingress(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "exec") == 0) { const char *workspace=getenv("PROBE_WORKSPACE"); if(workspace){setenv("TMPDIR",workspace,1);setenv("HOME",workspace,1);} execvp(argv[2],argv+2); perror("exec probe command"); return 127; }
    if (argc == 5 && strcmp(argv[1], "network") == 0) return network(argv[2],argv[3],argv[4]);
    if (argc == 3 && strcmp(argv[1], "files") == 0) return files(argv[2]);
    if (argc == 2 && strcmp(argv[1], "terminal") == 0) return terminal();
    return 2;
}
