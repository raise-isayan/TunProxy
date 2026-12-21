// SPDX-License-Identifier: MIT
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "auth.h"
#include "bytebuf.h"
#include "engine.h"
#include "http_request.h"
#include "log.h"
#include "proxy_handshake.h"
#include "sni.h"

/*
 * Terminates the TCP connections of the applications (RFC 9293) and relays the
 * data over ordinary sockets.
 *
 *   application --tun--> up ---(http conversion)---> out ---> socket
 *   application <--tun-- down <---------------------------- socket
 *
 * "down" holds everything that is not acknowledged by the application yet, so
 * that it can be sent again. Data arriving out of order is not stored, the
 * application side (the local kernel) will send it again.
 */

#define TCP_HEADER_LEN 20
#define FLAG_FIN 0x01
#define FLAG_SYN 0x02
#define FLAG_RST 0x04
#define FLAG_PSH 0x08
#define FLAG_ACK 0x10

#define OPT_END 0
#define OPT_NOP 1
#define OPT_MSS 2
#define OPT_WINDOW_SCALE 3

#define PORT_DNS 53
#define PORT_HTTP 80
#define PORT_HTTPS 443

#define UP_LIMIT (256 * 1024)
#define DOWN_LIMIT (512 * 1024)
#define READ_SIZE (64 * 1024)
#define SMALL_WINDOW (16 * 1024)
#define RECEIVE_SCALE 3 // enough to announce UP_LIMIT
#define DEFAULT_MSS 536
#define HELLO_LIMIT (32 * 1024)

#define CONNECT_TIMEOUT_MS 30000
#define HALF_CLOSED_TIMEOUT_MS 120000
#define IDLE_TIMEOUT_MS 3600000
#define HELLO_TIMEOUT_MS 1000 // for the rest of a ClientHello
#define RETRANSMIT_MS 500
#define RETRANSMIT_MAX_MS 8000
#define RETRANSMIT_TRIES 8
#define FAST_RETRANSMIT_ACKS 3

// Socket side
enum stage {
    STAGE_CONNECTING, // waiting for the socket
    STAGE_FIRST_DATA, // connected to the proxy, the request depends on the first data
    STAGE_HANDSHAKE,  // waiting for the proxy to open the tunnel
    STAGE_RELAY
};

struct tcp_flow {
    struct flow base;
    enum stage stage;
    bool via_proxy;

    // Application side, sequence numbers as in RFC 9293
    bool syn_sent;        // SYN-ACK was sent
    bool established;     // SYN-ACK was acknowledged
    uint16_t mss;         // largest segment to send
    bool scaling;         // window scaling is in use
    uint8_t send_scale;
    uint32_t irs;         // initial sequence number of the application
    uint32_t rcv_nxt;
    uint32_t snd_una;
    uint32_t snd_nxt;     // includes FIN
    uint32_t snd_wnd;
    uint32_t announced;   // receive window in the last segment sent
    bool fin_received;
    bool fin_sent;
    bool fin_acked;
    int duplicate_acks;

    // Retransmission or window probe
    int64_t timer;        // 0 when not running
    int tries;

    // Socket side
    bool eof;             // the remote side sent everything
    bool write_shutdown;
    bool write_blocked;
    int64_t hello_deadline;
    struct bytebuf up;
    struct bytebuf out;
    struct bytebuf down;  // starts at snd_una
    struct bytebuf reply; // of the proxy during the handshake
    struct proxy_handshake handshake;
    bool http;            // requests are converted for a HTTP proxy
    struct http_request_stream request;
};

static bool seq_before(uint32_t a, uint32_t b) {
    return (int32_t) (a - b) < 0;
}

// Application side

static size_t receive_space(const struct tcp_flow *t) {
    return t->up.len < UP_LIMIT ? UP_LIMIT - t->up.len : 0;
}

static bool send_segment(struct engine *e, struct tcp_flow *t, uint32_t seq, uint8_t flags,
                         const uint8_t *data, size_t len) {
    const struct flow_key *key = &t->base.key;
    uint8_t *tcp = engine_reply_body(e, key->version);
    size_t header = TCP_HEADER_LEN;
    size_t window = receive_space(t);

    if (flags & FLAG_SYN) {
        tcp[header++] = OPT_MSS;
        tcp[header++] = 4;
        put_be16(tcp + header, (uint16_t) (TUN_MTU - ip_header_len(key->version) - TCP_HEADER_LEN));
        header += 2;
        if (t->scaling) {
            tcp[header++] = OPT_NOP;
            tcp[header++] = OPT_WINDOW_SCALE;
            tcp[header++] = 3;
            tcp[header++] = RECEIVE_SCALE;
        }
    } else if (t->scaling) {
        window >>= RECEIVE_SCALE;
    }
    if (window > 0xFFFF) {
        window = 0xFFFF;
    }
    t->announced = (uint32_t) (t->scaling && !(flags & FLAG_SYN) ? window << RECEIVE_SCALE : window);

    put_be16(tcp, key->dport);
    put_be16(tcp + 2, key->sport);
    put_be32(tcp + 4, seq);
    put_be32(tcp + 8, flags & FLAG_ACK ? t->rcv_nxt : 0);
    tcp[12] = (uint8_t) (header / 4 << 4);
    tcp[13] = flags;
    put_be16(tcp + 14, (uint16_t) window);
    put_be32(tcp + 16, 0); // checksum, urgent pointer
    if (len > 0) {
        memcpy(tcp + header, data, len);
    }
    put_be16(tcp + 16, packet_reply_checksum(key, tcp, header + len));
    return engine_reply(e, key, header + len);
}

static void send_ack(struct engine *e, struct tcp_flow *t) {
    send_segment(e, t, t->snd_nxt, FLAG_ACK, NULL, 0);
}

static void send_syn_ack(struct engine *e, struct tcp_flow *t) {
    send_segment(e, t, t->snd_una, FLAG_SYN | FLAG_ACK, NULL, 0);
}

// Give up: tell the application and forget the connection
static void tcp_abort(struct engine *e, struct tcp_flow *t) {
    if (!t->base.closed) {
        send_segment(e, t, t->snd_nxt, FLAG_RST | FLAG_ACK, NULL, 0);
        flow_close(e, &t->base);
    }
}

// Reset for a segment that does not belong to a connection, RFC 9293 3.10.7.1
static void refuse(struct engine *e, const struct flow_key *key, uint32_t seq, uint32_t ack,
                   uint8_t flags, size_t len) {
    if (flags & FLAG_RST) {
        return;
    }
    struct tcp_flow t = {.base.key = *key};
    if (flags & FLAG_ACK) {
        send_segment(e, &t, ack, FLAG_RST, NULL, 0);
    } else {
        t.rcv_nxt = seq + (uint32_t) len + (flags & FLAG_SYN ? 1 : 0) + (flags & FLAG_FIN ? 1 : 0);
        send_segment(e, &t, 0, FLAG_RST | FLAG_ACK, NULL, 0);
    }
}

// Deadline of the flow: whichever comes first of inactivity and the timers
static void schedule(struct engine *e, struct tcp_flow *t) {
    int64_t timeout = IDLE_TIMEOUT_MS;
    if (t->stage == STAGE_CONNECTING || t->stage == STAGE_HANDSHAKE || !t->established) {
        timeout = CONNECT_TIMEOUT_MS;
    } else if (t->fin_received || t->fin_sent) {
        timeout = HALF_CLOSED_TIMEOUT_MS;
    }
    int64_t deadline = t->base.last_active + timeout;
    if (t->timer != 0 && t->timer < deadline) {
        deadline = t->timer;
    }
    if (t->hello_deadline != 0 && t->hello_deadline < deadline) {
        deadline = t->hello_deadline;
    }
    flow_set_deadline(e, &t->base, deadline);
}

static void restart_timer(struct engine *e, struct tcp_flow *t) {
    int64_t delay = (int64_t) RETRANSMIT_MS << t->tries;
    t->timer = e->now + (delay < RETRANSMIT_MAX_MS ? delay : RETRANSMIT_MAX_MS);
}

// Bytes of "down" that were sent and not acknowledged
static size_t in_flight(const struct tcp_flow *t) {
    return t->snd_nxt - t->snd_una - (t->fin_sent && !t->fin_acked ? 1 : 0);
}

// Send as much data as the window of the application allows
static void push_down(struct engine *e, struct tcp_flow *t) {
    if (!t->established) {
        return;
    }
    size_t sent = in_flight(t);
    while (sent < t->down.len && sent < t->snd_wnd) {
        size_t n = t->down.len - sent;
        if (n > t->snd_wnd - sent) {
            n = t->snd_wnd - sent;
        }
        if (n > t->mss) {
            n = t->mss;
        }
        uint8_t flags = sent + n == t->down.len ? FLAG_ACK | FLAG_PSH : FLAG_ACK;
        if (!send_segment(e, t, t->snd_nxt, flags, bb_data(&t->down) + sent, n)) {
            break; // the timer takes care of it
        }
        t->snd_nxt += (uint32_t) n;
        sent += n;
    }
    if (t->eof && !t->fin_sent && sent == t->down.len) {
        send_segment(e, t, t->snd_nxt, FLAG_FIN | FLAG_ACK, NULL, 0);
        t->snd_nxt++;
        t->fin_sent = true;
    }
    bool waiting = t->down.len > 0 || t->snd_nxt != t->snd_una;
    if (!waiting) {
        t->timer = 0;
    } else if (t->timer == 0) {
        restart_timer(e, t);
    }
}

// Go back to the first unacknowledged byte
static void retransmit(struct engine *e, struct tcp_flow *t) {
    t->snd_nxt = t->snd_una;
    t->fin_sent = false;
    push_down(e, t);
}

static void timer_expired(struct engine *e, struct tcp_flow *t) {
    if (t->established && t->snd_wnd == 0 && t->down.len > 0) {
        // Window probe: an old sequence number makes the application send an ACK.
        // The connection stays open as long as these are answered.
        if (t->tries < RETRANSMIT_TRIES) {
            t->tries++;
        }
        send_segment(e, t, t->snd_una - 1, FLAG_ACK, NULL, 0);
        restart_timer(e, t);
        return;
    }
    if (++t->tries > RETRANSMIT_TRIES) {
        LOGW("TCP: no acknowledgement from the application");
        tcp_abort(e, t);
        return;
    }
    restart_timer(e, t);
    if (!t->established) {
        send_syn_ack(e, t);
    } else {
        retransmit(e, t);
    }
}

// Socket side

static void update_interest(struct engine *e, struct tcp_flow *t) {
    uint32_t events = 0;
    if (t->stage == STAGE_CONNECTING) {
        events = EPOLLOUT;
    } else {
        if (!t->eof && t->down.len < DOWN_LIMIT) {
            events |= EPOLLIN;
        }
        if (t->write_blocked) {
            events |= EPOLLOUT;
        }
    }
    flow_set_interest(e, &t->base, events);
}

static bool open_socket(struct engine *e, struct tcp_flow *t) {
    struct sockaddr_storage address;
    socklen_t len;
    if (t->via_proxy) {
        address = e->config.proxy;
        len = e->config.proxy_len;
    } else {
        len = flow_remote_address(&t->base.key, &address);
    }
    int fd = engine_socket(e, address.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        return false;
    }
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    if (connect(fd, (struct sockaddr *) &address, len) != 0 && errno != EINPROGRESS) {
        LOGW("TCP connect: %s", strerror(errno));
        close(fd);
        return false;
    }
    flow_set_fd(e, &t->base, fd);
    t->stage = STAGE_CONNECTING;
    t->write_blocked = false;
    return true;
}

// Write a buffer to the socket, returns false on errors
static bool write_socket(struct tcp_flow *t, struct bytebuf *b) {
    while (b->len > 0 && !t->write_blocked) {
        ssize_t n = send(t->base.fd, bb_data(b), b->len, MSG_NOSIGNAL);
        if (n >= 0) {
            bb_drop(b, (size_t) n);
        } else if (errno == EAGAIN) {
            t->write_blocked = true;
        } else if (errno != EINTR) {
            LOGW("TCP send: %s", strerror(errno));
            return false;
        }
    }
    return true;
}

static bool start_handshake(struct tcp_flow *t) {
    t->stage = STAGE_HANDSHAKE;
    bb_free(&t->out);
    bb_free(&t->reply);
    if (!handshake_start(&t->handshake, &t->out)) {
        LOGW("TCP: destination %s is not supported by the proxy type", t->handshake.host);
        return false;
    }
    return true;
}

// The first data decides how the proxy is used. Returns false on errors.
static bool select_proxy_request(struct engine *e, struct tcp_flow *t) {
    const struct flow_key *key = &t->base.key;
    struct proxy_handshake *h = &t->handshake;
    const uint8_t *data = bb_data(&t->up);

    // The name given to the DNS resolver of the application takes precedence
    bool named = h->host[0] != '\0';
    char server_name[sizeof(h->host)];
    enum sni_result sni = sni_extract(data, t->up.len, server_name, sizeof(server_name));
    if (sni == SNI_INCOMPLETE && !named && t->up.len < HELLO_LIMIT && !t->fin_received) {
        if (t->hello_deadline == 0) {
            t->hello_deadline = e->now + HELLO_TIMEOUT_MS;
        }
        if (e->now < t->hello_deadline) {
            return true;
        }
    }
    t->hello_deadline = 0;
    if (!named && sni == SNI_FOUND) {
        memcpy(h->host, server_name, sizeof(server_name));
    } else if (!named) {
        inet_ntop(key->version == 4 ? AF_INET : AF_INET6, key->dst, h->host, sizeof(h->host));
    }
    h->port = key->dport;
    h->type = e->config.proxy_type;

    bool tunnel = h->type != PROXY_HTTP || sni != SNI_NOT_TLS || key->dport == PORT_HTTPS ||
                  (key->dport != PORT_HTTP && !http_is_request(data, t->up.len));
    if (tunnel) {
        return start_handshake(t);
    }
    t->http = true;
    t->stage = STAGE_RELAY;
    return true;
}

// Move data of the application towards the socket, returns false on errors
static bool pump_up(struct engine *e, struct tcp_flow *t) {
    if (t->stage == STAGE_FIRST_DATA && t->up.len > 0 && !select_proxy_request(e, t)) {
        return false;
    }
    if (t->stage == STAGE_FIRST_DATA && t->fin_received && t->up.len == 0) {
        t->stage = STAGE_RELAY; // closed without sending anything
    }
    if (t->stage == STAGE_CONNECTING || t->base.fd < 0) {
        return true;
    }
    if (!write_socket(t, &t->out)) {
        return false;
    }
    if (t->stage != STAGE_RELAY) {
        return true;
    }
    if (t->http) {
        if (t->out.len == 0 && t->up.len > 0 &&
            !http_request_convert(&t->request, &t->up, &t->out, t->fin_received)) {
            return false;
        }
        if (!write_socket(t, &t->out)) {
            return false;
        }
    } else if (!write_socket(t, &t->up)) {
        return false;
    }
    if (t->fin_received && !t->write_shutdown && t->up.len == 0 && t->out.len == 0) {
        shutdown(t->base.fd, SHUT_WR);
        t->write_shutdown = true;
    }
    return true;
}

static bool handle_proxy_reply(struct engine *e, struct tcp_flow *t) {
    switch (handshake_receive(&t->handshake, &t->reply, &t->out)) {
        case HANDSHAKE_PENDING:
            return true;
        case HANDSHAKE_DONE:
            t->stage = STAGE_RELAY;
            // The remote side may have been faster than we are
            if (!bb_append(&t->down, bb_data(&t->reply), t->reply.len)) {
                return false;
            }
            bb_free(&t->reply);
            return true;
        case HANDSHAKE_RECONNECT:
            return open_socket(e, t);
        case HANDSHAKE_FAILED:
            break;
    }
    LOGW("The proxy refused %s:%u (%d)", t->handshake.host, t->handshake.port, t->handshake.error);
    return false;
}

static bool read_socket(struct engine *e, struct tcp_flow *t) {
    bool handshake = t->stage == STAGE_HANDSHAKE;
    struct bytebuf *b = handshake ? &t->reply : &t->down;
    uint8_t *dst = bb_reserve(b, READ_SIZE);
    if (dst == NULL) {
        return false;
    }
    ssize_t n = recv(t->base.fd, dst, READ_SIZE, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EINTR) {
            bb_drop(b, 0); // release the memory when the buffer is empty
            return true;
        }
        LOGW("TCP receive: %s", strerror(errno));
        return false;
    }
    t->base.last_active = e->now;
    if (n == 0) {
        t->eof = true;
        return !handshake;
    }
    if (handshake) {
        bb_commit(b, (size_t) n);
        return handle_proxy_reply(e, t);
    }
    // Requests that follow can be authenticated once the challenge is known
    if (t->http && auth_enabled() && http_status(dst, (size_t) n) == 407) {
        size_t head = http_head_length(dst, (size_t) n);
        auth_parse_challenge((const char *) dst, head > 0 ? head : (size_t) n, NULL);
    }
    bb_commit(b, (size_t) n);
    return true;
}

static bool socket_connected(struct engine *e, struct tcp_flow *t) {
    t->base.last_active = e->now;
    if (t->syn_sent) {
        return start_handshake(t); // connected again to send the credentials
    }
    t->stage = t->via_proxy ? STAGE_FIRST_DATA : STAGE_RELAY;
    t->syn_sent = true;
    send_syn_ack(e, t);
    t->snd_nxt++;
    restart_timer(e, t);
    return true;
}

// Bring everything up to date after something has changed
static void settle(struct engine *e, struct tcp_flow *t, bool ok) {
    if (t->base.closed) {
        return;
    }
    if (!ok || !pump_up(e, t)) {
        tcp_abort(e, t);
        return;
    }
    push_down(e, t);
    if (t->eof && t->write_shutdown) {
        flow_set_fd(e, &t->base, -1);
        if (t->fin_acked) {
            flow_close(e, &t->base);
            return;
        }
    }
    // Tell the application when there is space again
    if (t->established && t->announced < SMALL_WINDOW && receive_space(t) >= UP_LIMIT / 2 &&
        !t->fin_received) {
        send_ack(e, t);
    }
    update_interest(e, t);
    schedule(e, t);
}

static void tcp_event(struct engine *e, struct flow *f, uint32_t events) {
    struct tcp_flow *t = (struct tcp_flow *) f;
    bool ok = true;
    if (events & EPOLLERR) {
        int error = 0;
        socklen_t len = sizeof(error);
        getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &error, &len);
        LOGW("TCP socket: %s", strerror(error));
        ok = false;
    } else if (t->stage == STAGE_CONNECTING) {
        ok = socket_connected(e, t);
    } else {
        if (events & EPOLLOUT) {
            t->write_blocked = false;
        }
        if ((events & (EPOLLIN | EPOLLHUP)) && !t->eof) {
            ok = read_socket(e, t);
        }
    }
    settle(e, t, ok);
}

static void tcp_deadline(struct engine *e, struct flow *f) {
    struct tcp_flow *t = (struct tcp_flow *) f;
    if (t->timer != 0 && t->timer <= e->now) {
        timer_expired(e, t);
        if (f->closed) {
            return;
        }
    }
    if (t->hello_deadline != 0 && t->hello_deadline <= e->now) {
        settle(e, t, true);
        if (f->closed) {
            return;
        }
    }
    schedule(e, t);
    if (f->deadline <= e->now) {
        tcp_abort(e, t);
    }
}

static void tcp_release(struct flow *f) {
    struct tcp_flow *t = (struct tcp_flow *) f;
    bb_free(&t->up);
    bb_free(&t->out);
    bb_free(&t->down);
    bb_free(&t->reply);
}

static const struct flow_ops tcp_ops = {tcp_event, tcp_deadline, tcp_release};

// Segments from the application

static void parse_syn_options(struct tcp_flow *t, const uint8_t *p, const uint8_t *end) {
    size_t limit = TUN_MTU - ip_header_len(t->base.key.version) - TCP_HEADER_LEN;
    t->mss = DEFAULT_MSS;
    while (p < end && *p != OPT_END) {
        if (*p == OPT_NOP) {
            p++;
            continue;
        }
        if (end - p < 2 || p[1] < 2 || p[1] > end - p) {
            break;
        }
        if (p[0] == OPT_MSS && p[1] == 4 && get_be16(p + 2) > 0) {
            t->mss = get_be16(p + 2);
        } else if (p[0] == OPT_WINDOW_SCALE && p[1] == 3) {
            t->scaling = true;
            t->send_scale = p[2] <= 14 ? p[2] : 14;
        }
        p += p[1];
    }
    if (t->mss > limit) {
        t->mss = (uint16_t) limit;
    }
}

static void tcp_open(struct engine *e, const struct flow_key *key, uint32_t seq, uint16_t window,
                     const uint8_t *options, const uint8_t *options_end) {
    const char *name = NULL;
    if (e->fake_dns != NULL && fake_dns_is_fake(key)) {
        name = fake_dns_name(e->fake_dns, key);
        if (name == NULL) {
            refuse(e, key, seq, 0, FLAG_SYN, 0);
            return;
        }
    }
    struct tcp_flow *t = (struct tcp_flow *) flow_create(e, key, &tcp_ops, sizeof(*t));
    if (t == NULL) {
        return; // the application tries again
    }
    parse_syn_options(t, options, options_end);
    t->irs = seq;
    t->rcv_nxt = seq + 1;
    t->snd_una = t->snd_nxt = arc4random();
    t->snd_wnd = window;
    if (name != NULL) {
        snprintf(t->handshake.host, sizeof(t->handshake.host), "%s", name);
        t->via_proxy = true;
    } else {
        // DNS over TCP must not bypass the proxy when it is in charge of the names
        t->via_proxy = key->dport != e->config.proxy_port &&
                       (key->dport != PORT_DNS || e->fake_dns != NULL);
    }
    if (!open_socket(e, t)) {
        tcp_abort(e, t);
        return;
    }
    update_interest(e, t);
    schedule(e, t);
}

// Returns false when the segment should be ignored
static bool process_ack(struct engine *e, struct tcp_flow *t, uint32_t ack, uint32_t window,
                        bool pure_ack) {
    // After going back, data that was sent earlier may still be acknowledged
    uint32_t end = t->snd_una + (uint32_t) t->down.len +
                   ((t->eof && !t->fin_acked) || !t->established ? 1 : 0);
    if (seq_before(end, ack)) {
        send_ack(e, t);
        return false;
    }
    if (!t->established) {
        if (ack != t->snd_nxt) {
            return false;
        }
        t->established = true;
        t->snd_una = ack;
        t->snd_wnd = window;
        t->timer = 0;
        t->tries = 0;
        return true;
    }
    if (seq_before(ack, t->snd_una)) {
        return true;
    }
    uint32_t acked = ack - t->snd_una;
    if (acked > 0) {
        if (acked > t->down.len) {
            acked = (uint32_t) t->down.len;
            t->fin_sent = t->fin_acked = true;
        }
        if (seq_before(t->snd_nxt, ack)) {
            t->snd_nxt = ack;
        }
        bb_drop(&t->down, acked);
        t->snd_una = ack;
        t->duplicate_acks = 0;
        t->tries = 0;
        t->timer = 0; // started again when there is more
    } else if (window != t->snd_wnd) {
        t->duplicate_acks = 0;
        t->tries = 0;
        t->timer = 0;
    } else if (pure_ack && in_flight(t) > 0 && ++t->duplicate_acks == FAST_RETRANSMIT_ACKS) {
        t->snd_wnd = window;
        retransmit(e, t);
    }
    t->snd_wnd = window;
    return true;
}

// Returns false when out of memory
static bool process_data(struct engine *e, struct tcp_flow *t, uint32_t seq, const uint8_t *data,
                         size_t len, bool fin) {
    if (len == 0 && !fin) {
        if (seq_before(seq, t->rcv_nxt)) {
            send_ack(e, t); // keep-alive
        }
        return true;
    }
    uint32_t known = t->rcv_nxt - seq; // part received earlier
    if (seq_before(t->rcv_nxt, seq) || known > len || t->fin_received) {
        send_ack(e, t); // a gap, or nothing new
        return true;
    }
    data += known;
    len -= known;
    size_t space = receive_space(t);
    if (len > space) {
        len = space;
        fin = false;
    }
    if (!bb_append(&t->up, data, len)) {
        return false;
    }
    t->rcv_nxt += (uint32_t) len;
    if (fin) {
        t->rcv_nxt++;
        t->fin_received = true;
    }
    if (!pump_up(e, t)) {
        return false;
    }
    send_ack(e, t);
    return true;
}

void tcp_input(struct engine *e, struct packet *p) {
    if (p->len < TCP_HEADER_LEN) {
        return;
    }
    const uint8_t *tcp = p->body;
    size_t header = (size_t) (tcp[12] >> 4) * 4;
    if (header < TCP_HEADER_LEN || header > p->len) {
        return;
    }
    p->key.sport = get_be16(tcp);
    p->key.dport = get_be16(tcp + 2);
    uint32_t seq = get_be32(tcp + 4);
    uint32_t ack = get_be32(tcp + 8);
    uint8_t flags = tcp[13];
    uint16_t window = get_be16(tcp + 14);
    size_t len = p->len - header;

    struct tcp_flow *t = (struct tcp_flow *) flow_find(e, &p->key);
    if (t != NULL && (flags & FLAG_SYN) && seq != t->irs) {
        flow_close(e, &t->base); // the application uses the port for a new connection
        t = NULL;
    }
    if (t == NULL) {
        if ((flags & (FLAG_SYN | FLAG_ACK | FLAG_RST | FLAG_FIN)) == FLAG_SYN) {
            tcp_open(e, &p->key, seq, window, tcp + TCP_HEADER_LEN, tcp + header);
        } else {
            refuse(e, &p->key, seq, ack, flags, len);
        }
        return;
    }

    // The peer is the local kernel: there is no need to be suspicious about a RST
    if (flags & FLAG_RST) {
        flow_close(e, &t->base);
        return;
    }
    t->base.last_active = e->now;
    if (flags & FLAG_SYN) {
        if (t->syn_sent && !t->established) {
            send_syn_ack(e, t);
        }
        return;
    }
    if (!(flags & FLAG_ACK) || !t->syn_sent) {
        return;
    }
    if (!process_ack(e, t, ack, (uint32_t) window << t->send_scale, len == 0 && !(flags & FLAG_FIN))) {
        return;
    }
    settle(e, t, process_data(e, t, seq, tcp + header, len, flags & FLAG_FIN));
}
