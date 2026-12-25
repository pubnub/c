/* Copyright (c) 2024-2026 PubNub Inc. */

/**
 * @file socket.h
 * @brief Host stub of zephyr/net/socket.h: the zsock_* declarations and the
 *        poll constants zephyr_socket_ops.c uses. Host headers supply the
 *        socket types and constants. Does not include <poll.h>.
 */

#ifndef PN_ZEPHYR_STUB_NET_SOCKET_H
#define PN_ZEPHYR_STUB_NET_SOCKET_H

#include <stddef.h>
#include <stdint.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <zephyr/kernel.h>

struct zsock_pollfd {
    int   fd;
    short events;
    short revents;
};

#define ZSOCK_POLLIN  1
#define ZSOCK_POLLOUT 4
#define ZSOCK_POLLERR 8
#define ZSOCK_POLLHUP 16

#define ZFD_IOCTL_FIONBIO 21

int     zsock_socket(int family, int type, int proto);
int     zsock_close(int sock);
int     zsock_connect(int sock, const struct sockaddr* addr, socklen_t addrlen);
ssize_t zsock_send(int sock, const void* buf, size_t len, int flags);
ssize_t zsock_recv(int sock, void* buf, size_t max_len, int flags);
ssize_t zsock_sendto(int                    sock,
                     const void*            buf,
                     size_t                 len,
                     int                    flags,
                     const struct sockaddr* dest_addr,
                     socklen_t              addrlen);
ssize_t zsock_recvfrom(int              sock,
                       void*            buf,
                       size_t           max_len,
                       int              flags,
                       struct sockaddr* src_addr,
                       socklen_t*       addrlen);
int zsock_setsockopt(int sock, int level, int optname, const void* optval, socklen_t optlen);
int zsock_getsockopt(int sock, int level, int optname, void* optval, socklen_t* optlen);
int zsock_ioctl(int fd, unsigned long request, ...);
int zsock_poll(struct zsock_pollfd* fds, int nfds, int timeout);
int zsock_socketpair(int family, int type, int proto, int* sv);

#endif /* PN_ZEPHYR_STUB_NET_SOCKET_H */
