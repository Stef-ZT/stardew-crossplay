// See sw.h. One worker thread per session polls non-blocking sockets; the game thread only queues
// messages (sw_send) under g_lock. Python names in comments refer to sv_join.py.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <orbis/libkernel.h>
#include <orbis/Net.h>
#include "pia.h"
#include "sw.h"
#include "advert_template.h"

#define SOL_SOCKET 0xffff
#define SO_REUSEADDR 0x0004
#define SO_BROADCAST 0x0020
#define SO_SNDBUF 0x1001
#define SO_NBIO 0x1200

typedef struct { uint8_t len, family; uint16_t port; uint8_t addr[4]; uint8_t zero[8]; } Sin;

// Stardew's own join values, learned by --host from a Switch (sv_params.json)
static const uint8_t PROTOCOLS[5][2] = {{1, 0}, {3, 5}, {10, 3}, {13, 7}, {15, 0}};
static const uint8_t APP_VER[2] = {0x00, 0x01}, TOKEN[1] = {0x7b};

static OrbisPthreadMutex g_lock;
static OrbisPthread g_thread;
static volatile int g_run, g_started;
static int g_join_mode;

// ------------------------------------------------------------------ helpers
static double now_ms(void) { return sceKernelGetProcessTime() / 1000.0; }
static uint64_t g_rng;
static uint32_t rnd(void) {
    if (!g_rng) g_rng = sceKernelGetProcessTime() * 0x9E3779B97F4A7C15ull | 1;
    g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 16);
}
static void rnd_bytes(uint8_t *o, int n) { for (int i = 0; i < n; i++) o[i] = (uint8_t)rnd(); }

static void opt(int s, int name, int v) { sceNetSetsockopt(s, SOL_SOCKET, name, &v, sizeof v); }
static Sin sin_of(const uint8_t ip[4], uint16_t port) {
    Sin a; memset(&a, 0, sizeof a);
    a.len = sizeof a; a.family = ORBIS_NET_AF_INET; a.port = sceNetHtons(port);
    if (ip) memcpy(a.addr, ip, 4);
    return a;
}
static int udp_open(uint16_t port) {
    int s = sceNetSocket("svb_udp", ORBIS_NET_AF_INET, ORBIS_NET_SOCK_DGRAM, 0);
    if (s < 0) return s;
    opt(s, SO_REUSEADDR, 1); opt(s, SO_BROADCAST, 1); opt(s, SO_SNDBUF, 1 << 20); opt(s, SO_NBIO, 1);
    Sin a = sin_of(0, port);
    if (sceNetBind(s, (OrbisNetSockaddr *)&a, sizeof a) < 0) { svlog("udp bind %d failed\n", port); sceNetSocketClose(s); return -1; }
    return s;
}
static int tcp_listen(uint16_t port) {
    int s = sceNetSocket("svb_tcpl", ORBIS_NET_AF_INET, ORBIS_NET_SOCK_STREAM, 0);
    if (s < 0) return s;
    opt(s, SO_REUSEADDR, 1); opt(s, SO_NBIO, 1);
    Sin a = sin_of(0, port);
    if (sceNetBind(s, (OrbisNetSockaddr *)&a, sizeof a) < 0 || sceNetListen(s, 2) < 0) {
        svlog("tcp listen %d failed\n", port); sceNetSocketClose(s); return -1;
    }
    return s;
}
static void sclose(int *s) { if (*s >= 0) sceNetSocketClose(*s); *s = -1; }

static int local_ip_for(const uint8_t dst[4], uint8_t out[4]) {   // pia_tap.local_ip_for
    int s = sceNetSocket("svb_route", ORBIS_NET_AF_INET, ORBIS_NET_SOCK_DGRAM, 0);
    if (s < 0) return 0;
    Sin a = sin_of(dst, LDN_PORT), me; OrbisNetSocklen_t l = sizeof me;
    int ok = sceNetConnect(s, (OrbisNetSockaddr *)&a, sizeof a) >= 0 && sceNetGetsockname(s, (OrbisNetSockaddr *)&me, &l) >= 0;
    sceNetSocketClose(s);
    if (ok) memcpy(out, me.addr, 4);
    return ok;
}

static uint8_t g_peers[4][4]; static int g_npeers;
static volatile int g_peers_dirty;
void sw_set_peers(const uint8_t (*ips)[4], int n) { memcpy(g_peers, ips, n * 4); g_npeers = n; }
int sw_get_peers(uint8_t (*ips)[4]) { memcpy(ips, g_peers, g_npeers * 4); g_peers_dirty = 0; return g_npeers; }
int sw_peers_dirty(void) { return g_peers_dirty; }
static void learn_peer(const uint8_t ip[4]) {   // a Switch we heard from: reach it directly from now on
    for (int i = 0; i < g_npeers; i++) if (!memcmp(g_peers[i], ip, 4)) return;
    if (g_npeers == 4) memmove(g_peers, g_peers + 1, 3 * 4), g_npeers = 3;   // keep the newest four
    memcpy(g_peers[g_npeers++], ip, 4);
    g_peers_dirty = 1;
}

// One datagram to every address of our /24 and its broadcast address: unicast reaches consoles on networks
// that drop broadcasts between devices. shortcut: assumes a /24 network (home routers), a mask read would
// cover others.
static void sweep(int s, const uint8_t *d, int n, uint16_t port) {
    static const uint8_t out_ip[4] = {192, 168, 0, 1};   // any off-host address: gives our LAN address
    uint8_t mine[4], ip[4];
    if (!local_ip_for(out_ip, mine)) return;
    memcpy(ip, mine, 3);
    for (int h = 1; h <= 255; h++) {
        if (h == mine[3]) continue;
        ip[3] = (uint8_t)h;
        Sin to = sin_of(ip, port);
        sceNetSendto(s, d, n, 0, (OrbisNetSockaddr *)&to, sizeof to);
    }
}

// The PC bridge answers b"SVBP" with b"SVBR" on UDP 24645. Tries ip first; sweep: then the whole network.
int sw_find_pc(char *ip, int cap, int do_sweep) {
    int s = udp_open(0), found = 0;
    if (s < 0) return 0;
    for (int round = 0; round < 2 && !found; round++) {
        uint8_t a[4];
        if (round == 0) {
            if (!ip[0] || sceNetInetPton(ORBIS_NET_AF_INET, ip, a) != 1) continue;
            Sin to = sin_of(a, 24645);
            sceNetSendto(s, "SVBP", 4, 0, (OrbisNetSockaddr *)&to, sizeof to);
        } else if (do_sweep) sweep(s, (const uint8_t *)"SVBP", 4, 24645);
        else break;
        for (double end = now_ms() + (round ? 800 : 400); now_ms() < end && !found;) {
            Sin from; OrbisNetSocklen_t fl = sizeof from; char r[8];
            int n = sceNetRecvfrom(s, r, sizeof r, 0, (OrbisNetSockaddr *)&from, &fl);
            if (n == 4 && !memcmp(r, "SVBR", 4)) {
                snprintf(ip, cap, "%d.%d.%d.%d", from.addr[0], from.addr[1], from.addr[2], from.addr[3]);
                found = 1;
            } else if (n < 0) sceKernelUsleep(5000);
        }
    }
    sceNetSocketClose(s);
    return found;
}

// ------------------------------------------------------------------ session state (one at a time)
static int s_udp = -1, s_relay_udp = -1, s_relay_tcp = -1, s_station = -1;
static uint8_t me[4], peer_ip[4];          // peer: the Switch (guest in host mode, host in join mode)
static PiaCrypto crypto; static int have_crypto;
static uint64_t nonce;
static uint16_t pktid_mesh = 1, pktid_host = 1;
static GameStream gs;
static uint8_t tcpbuf[8192]; static int tcpbuf_n;
static uint8_t info[NETWORK_INFO_SIZE];
static uint8_t our_mac[6], const_id[8];

// PiaLink.send: one message per datagram. pktid < 0: the per-channel counter.
static void send1(int proto, const uint8_t *payload, int n, int msgflags, uint16_t dst, uint16_t src,
                  int compress, int establishing, int footer_var, int pktid) {
    static uint8_t msgs[1400], dg[1600];
    if (n > 1300 || !have_crypto) return;
    int mn = pia_message(msgs, proto, payload, n, msgflags);
    if (pktid < 0) {
        uint16_t *c = dst == SESSION_VAR ? &pktid_mesh : &pktid_host;
        pktid = *c; *c = *c < 0xffff ? *c + 1 : 1;
    }
    PiaSendOpt o = {compress, establishing, footer_var, dst, src, (uint16_t)pktid};
    int len = pia_encode(&crypto, me, nonce++, &o, msgs, mn, dg);
    Sin to = sin_of(peer_ip, PIA_PORT);
    sceNetSendto(s_udp, dg, len, 0, (OrbisNetSockaddr *)&to, sizeof to);   // a full buffer drops it: resends cover it
}

typedef struct { uint16_t dst, src; int footer; } Addr;
static void emit_game(void *ctx, const uint8_t *p, int n, int mf) {
    Addr *a = ctx;
    send1(PROTO_RELIABLE, p, n, mf, a->dst, a->src, 0, 0, a->footer, -1);
}
static void deliver(void *ctx, const uint8_t *msg, int n) { sw_deliver(msg, n); }

static void pump_game(uint16_t dst, uint16_t src, double now) {   // our acks and frames to the Switch
    Addr a = {dst, src, dst};
    uint8_t ack[64];
    scePthreadMutexLock(&g_lock);
    if (gs_ack_due(&gs, now)) emit_game(&a, ack, gs_ack_item(&gs, ack), 0x40);
    gs_due(&gs, now, emit_game, &a);
    scePthreadMutexUnlock(&g_lock);
}

// ldn_mitm frames from a TCP stream: -> kind, body (RLE expanded) in out; 0 when incomplete
static int ldn_next(int *kind, uint8_t *out, int cap) {
    if (tcpbuf_n < 12) return 0;
    int ln = tcpbuf[6] | tcpbuf[7] << 8;
    if (tcpbuf_n < 12 + ln) return 0;
    *kind = tcpbuf[4];
    int n = tcpbuf[5] ? ldn_expand_rle(tcpbuf + 12, ln, out, cap) : (ln <= cap ? (memcpy(out, tcpbuf + 12, ln), ln) : -1);
    memmove(tcpbuf, tcpbuf + 12 + ln, tcpbuf_n - 12 - ln);
    tcpbuf_n -= 12 + ln;
    return n < 0 ? -1 : n + 1;   // +1 so an empty body still counts
}
static int tcp_fill(int s) {   // -> 0 closed, 1 ok (data or none)
    if (tcpbuf_n >= (int)sizeof tcpbuf) return 1;
    int r = sceNetRecv(s, tcpbuf + tcpbuf_n, sizeof tcpbuf - tcpbuf_n, 0);
    if (r == 0) return 0;
    if (r > 0) tcpbuf_n += r;
    else if ((uint32_t)r != 0x80410123u) return 0;   // anything but EWOULDBLOCK
    return 1;
}

// ------------------------------------------------------------------ host: the PS4 hosts, a Switch joins
static uint16_t host_var, guest_var;
static int have_join, seated;
static SessionJoin join;
static double next_net, next_update, next_announce;
static int n_scans, n_bc_err;

static void apply_lobby(void) {
    char text[600];
    int tn = sw_lobby(text, sizeof text);
    if (tn > 0) { text[tn] = 0; advert_apply_lobby(info, text); }
}

static void set_host(void) {   // sv_join.run_host set_host
    uint8_t mac[6];
    ldn_mac(me, mac);
    memcpy(info + 0x20, mac, 6);
    info[104] = me[3]; info[105] = me[2]; info[106] = me[1]; info[107] = me[0];
    memcpy(info + 108, mac, 6);
    info[114] = 0; info[115] = 1;
    memset(info + 116, 0, 33); memcpy(info + 116, "PS4 Host", 8);
    if (info[103] < 1) info[103] = 1;
    apply_lobby();
}

static void reset_guest(const char *why) {   // the Switch left: forget its seat, keep hosting for the next
    if (seated) { seated = 0; sw_guest(0, 0); }
    if (have_join || why) svlog("Switch guest gone: %s\n", why ? why : "");
    have_join = 0; guest_var = 0; next_update = 0;
    scePthreadMutexLock(&g_lock); gs_free(&gs); scePthreadMutexUnlock(&g_lock);
}

static void host_rx(const PiaMsg *m, double now) {
    const uint8_t *p = m->p; int n = m->n;
    uint8_t out[1300], r4[4];
    if (m->proto == PROTO_SESSION && n >= 1 && p[0] == 0) {
        SessionJoin j;
        if (!parse_session_join(p, n, &j)) { svlog("Switch: a Session join that does not parse\n"); return; }
        if (!have_join) svlog("the Switch asks to join (var %04x)\n", j.source_var);
        join = j; have_join = 1; guest_var = j.source_var;
        rnd_bytes(r4, 4);
        send1(PROTO_SESSION, out, build_session_join_response(out, &join, const_id, host_var, r4), -1,
              guest_var, host_var, 0, 0, guest_var, -1);
        if (!next_update) next_update = now;
    } else if (m->proto == PROTO_SESSION && n >= 13 && p[0] == 6) {
        uint32_t seq = (uint32_t)p[9] << 24 | p[10] << 16 | p[11] << 8 | p[12];
        if (seq == 0 && !seated && have_join) {
            seated = 1;
            svlog("the Switch is seated\n");
            sw_guest(1, (const char *)info + 180);   // node 1's user name, set at SyncNetwork
        }
    } else if (m->proto == PROTO_RTT && n >= 1 && p[0] == 0 && guest_var) {
        send1(PROTO_RTT, out, build_rtt_response(out, p, n), -1, SESSION_VAR, host_var, 0, 0, guest_var, -1);
    } else if (m->proto == PROTO_SESSION && n >= 1 && p[0] == 3 && guest_var) {
        rnd_bytes(r4, 4);
        int k = build_session_leave_response(out, p, n, r4);
        if (k) send1(PROTO_SESSION, out, k, -1, guest_var, host_var, 0, 0, guest_var, -1);
        reset_guest("left the farm");
    } else if (m->proto == PROTO_RELIABLE && guest_var) {
        if (seated) {
            scePthreadMutexLock(&g_lock);
            gs_on_frame(&gs, p, n, now, deliver, 0);
            scePthreadMutexUnlock(&g_lock);
        }
    }
}

static void host_loop(void) {
    static uint8_t buf[70000], pt[70000];
    host_var = rnd() % 0xfff0 + 2;
    while (g_run) {
        int busy = 0;
        char lob[8];
        double now = now_ms();
        if (guest_var && have_crypto) pump_game(guest_var, host_var, now);
        // scans: answer with our farm once the game has published one
        Sin from; OrbisNetSocklen_t fl = sizeof from;
        int r = sceNetRecvfrom(s_relay_udp, buf, 4096, 0, (OrbisNetSockaddr *)&from, &fl);
        if (r >= 12) {
            busy = 1;
            uint32_t magic = buf[0] | buf[1] << 8 | buf[2] << 16 | (uint32_t)buf[3] << 24;
            if (magic == LDN_MAGIC && buf[4] == LDN_SCAN) learn_peer(from.addr);
            if (magic == LDN_MAGIC && buf[4] == LDN_SCAN && n_scans++ < 5)
                svlog("scan from %d.%d.%d.%d\n", from.addr[0], from.addr[1], from.addr[2], from.addr[3]);
            if (magic == LDN_MAGIC && buf[4] == LDN_SCAN && sw_lobby(lob, sizeof lob) > 0 && local_ip_for(from.addr, me)) {
                set_host();
                int k = ldn_build(buf, LDN_SCAN_RESP, info, NETWORK_INFO_SIZE);
                sceNetSendto(s_relay_udp, buf, k, 0, (OrbisNetSockaddr *)&from, sizeof from);
            }
        }
        // Announce unasked too: ldn_mitm keeps any ScanResp that arrives in its 1 s scan window, and on some
        // networks broadcasts never get between the PS4 and the Switch. Once a second, only while no Switch
        // is in the game; to the known Switch addresses, or by broadcast when none is known yet.
        if (!seated && now >= next_announce && sw_lobby(lob, sizeof lob) > 0) {
            static const uint8_t out_ip[4] = {192, 168, 0, 1};   // any off-host address: gives our LAN address
            next_announce = now + 1000;
            if (local_ip_for(out_ip, me)) {
                set_host();
                int k = ldn_build(buf, LDN_SCAN_RESP, info, NETWORK_INFO_SIZE);
                uint8_t to_ip[4][4] = {{me[0], me[1], me[2], 255}};
                int nt = g_npeers ? g_npeers : 1;
                if (g_npeers) memcpy(to_ip, g_peers, g_npeers * 4);
                for (int t = 0; t < nt; t++) {
                    Sin to = sin_of(to_ip[t], LDN_PORT);
                    int sr = sceNetSendto(s_relay_udp, buf, k, 0, (OrbisNetSockaddr *)&to, sizeof to);
                    if (sr < 0 && n_bc_err++ < 3) svlog("announce to %d.%d.%d.%d failed %x\n", to_ip[t][0], to_ip[t][1], to_ip[t][2], to_ip[t][3], sr);
                }
            }
        }
        // a Switch connecting to the farm (ldn_mitm station)
        fl = sizeof from;
        int st = sceNetAccept(s_relay_tcp, (OrbisNetSockaddr *)&from, &fl);
        if (st >= 0) {
            if (s_station >= 0) { sclose(&s_station); reset_guest("replaced by a new connection"); }
            s_station = st; opt(st, SO_NBIO, 1); tcpbuf_n = 0;
            memcpy(peer_ip, from.addr, 4);
            learn_peer(peer_ip);
            svlog("Switch connected from %d.%d.%d.%d\n", peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3]);
        }
        if (s_station >= 0) {
            if (!tcp_fill(s_station)) {
                sclose(&s_station);
                reset_guest("closed its connection");
            } else {
                int kind, n;
                while ((n = ldn_next(&kind, pt, sizeof pt)) != 0) {
                    if (n < 0) continue;
                    n--;
                    if (kind == LDN_CONNECT && n == 64) {
                        Sin lm; OrbisNetSocklen_t ll = sizeof lm;
                        if (sceNetGetsockname(s_station, (OrbisNetSockaddr *)&lm, &ll) >= 0) memcpy(me, lm.addr, 4);
                        set_host();
                        memcpy(info + 168, pt, 64);
                        info[178] = 1; info[179] = 1; info[103] = 2;
                        int k = ldn_build(buf, LDN_SYNC_NETWORK, info, NETWORK_INFO_SIZE);
                        sceNetSend(s_station, buf, k, 0);
                        pia_crypto_init(&crypto, info + 0x10); have_crypto = 1;
                        ldn_mac(me, our_mac); ldn_constant_id(our_mac, const_id);
                        svlog("Switch station '%.32s' -> SyncNetwork sent; starting Pia\n", (char *)pt + 12);
                    }
                }
            }
        }
        if (have_crypto && !have_join && now >= next_net && s_station >= 0) {   // Net 0x11 every 0.5 s
            next_net = now + 500;
            uint8_t ips[2][4], out[512];
            memcpy(ips[0], me, 4); memcpy(ips[1], peer_ip, 4);
            int k = build_net_conn_request(out, 2, host_var, our_mac, crypto.net_id, ips, 2, 8);
            send1(PROTO_NET, out, k, -1, 0, host_var, 1, 1, -1, 0);
        }
        if (have_join && next_update && now >= next_update && !seated) {   // session update 0 until acked
            next_update = now + 500;
            uint8_t out[1300];
            int k = build_session_update(out, &join, const_id, host_var, me, " ", 0);
            send1(PROTO_SESSION, out, k, -1, SESSION_VAR, host_var, 0, 0, guest_var, -1);
        }
        fl = sizeof from;
        r = sceNetRecvfrom(s_udp, buf, sizeof buf, 0, (OrbisNetSockaddr *)&from, &fl);
        if (r > 0 && have_crypto && memcmp(from.addr, me, 4)) {
            busy = 1;
            PiaHeader h;
            int n = pia_decode(&crypto, from.addr, buf, r, &h, pt, sizeof pt);
            if (n >= 0) {
                PiaMsg m[32]; int used, cnt = pia_parse_messages(pt, n, m, 32, &used);
                for (int i = 0; i < cnt; i++) host_rx(&m[i], now);
            }
        }
        if (!busy) sceKernelUsleep(2000);
    }
    if (seated) { seated = 0; sw_guest(0, 0); }
}

// ------------------------------------------------------------------ join: a Switch hosts, the PS4 joins
enum { ST_NET, ST_FINALIZE, ST_CONNECTED };
static int jstate, have_host_var, have_rtt_tmpl;
static uint16_t our_var, j_host_var;
static uint8_t host_mac[6], random4[4], rtt_tmpl[21];
static double join_sent_tick = -1, rtt_tick = -1e9;
static uint64_t rtt_systime = 0x10000;

static void send_join(void) {
    uint8_t out[600], cid[8];
    ldn_constant_id(our_mac, cid);
    int k = build_session_join(out, cid, our_var, me, host_mac, j_host_var, " ", random4, PROTOCOLS, 5, APP_VER, TOKEN, 1);
    send1(PROTO_SESSION, out, k, -1, 0, our_var, 1, 1, -1, 0);
}

static void join_rx(const PiaMsg *m, double tick, double now) {   // run_join's loop + ConnectionManager.on_message
    const uint8_t *p = m->p; int n = m->n;
    uint8_t out[64];
    int hv = have_host_var ? j_host_var : 0;
    if (m->proto == PROTO_SESSION && n >= 3 && p[0] == 5) {   // update: ack its sequence
        out[0] = 6; ldn_constant_id(our_mac, out + 1);
        out[9] = out[10] = 0; out[11] = p[1]; out[12] = p[2]; out[13] = 0; out[14] = 1;
        send1(PROTO_SESSION, out, 15, -1, hv, our_var, 0, 0, hv, -1);
    } else if (m->proto == PROTO_SESSION && n > 3 && p[0] == 2) {
        svlog("Switch join response: %s (result %d)\n", p[3] == 1 ? "ACCEPTED" : "REFUSED", p[3]);
    } else if (m->proto == PROTO_RELIABLE) {
        scePthreadMutexLock(&g_lock);
        gs_on_frame(&gs, p, n, now, deliver, 0);
        scePthreadMutexUnlock(&g_lock);
    }
    if (m->proto == PROTO_NET && n >= 4) {
        if (p[1] == 0x11) {   // answered also once seated: the host waits for every station's 0x12
            uint32_t seq = 2;
            if (n >= 16) {
                seq = (uint32_t)p[4] << 24 | p[5] << 16 | p[6] << 8 | p[7];
                if (!have_host_var && jstate == ST_NET) { j_host_var = (uint16_t)(p[8] << 8 | p[9]); have_host_var = 1; }
                if (jstate == ST_NET) memcpy(host_mac, p + 10, 6);
            }
            send1(PROTO_NET, out, build_net_response(out, seq), -1, 0, 0, 0, 1, -1, 0);
            if (have_host_var && jstate == ST_NET) {
                send_join();
                if (join_sent_tick < 0) join_sent_tick = tick;
            }
        } else if (p[1] == 0x50) {
            uint32_t seq = n >= 8 ? (uint32_t)p[4] << 24 | p[5] << 16 | p[6] << 8 | p[7] : 1;
            send1(PROTO_NET, out, build_net_property_ack(out, seq), -1, 0, our_var, 0, 1, -1, -1);
        }
    } else if (m->proto == PROTO_SESSION) {
        if (jstate == ST_NET) { jstate = ST_FINALIZE; svlog("Switch host acked our join\n"); }
    } else if (m->proto == PROTO_RTT || m->proto == PROTO_RELIABLE) {
        if (jstate == ST_FINALIZE) { jstate = ST_CONNECTED; svlog("connected to the Switch farm\n"); }
        if (m->proto == PROTO_RTT && jstate != ST_NET && have_host_var && n >= 16 && p[0] == 0) {
            memset(rtt_tmpl, 0, 21); memcpy(rtt_tmpl, p, n < 21 ? n : 21); have_rtt_tmpl = 1;
            send1(PROTO_RTT, out, build_rtt_response(out, p, n), -1, SESSION_VAR, our_var, 0, 0, j_host_var, -1);
        }
    }
}

static void join_loop(void) {
    static uint8_t buf[70000], pt[70000];
    double t0 = now_ms();
    while (g_run) {
        int busy = 0;
        double now = now_ms(), tick = (now - t0) * 59.727 / 1000.0;
        if (have_host_var) pump_game(j_host_var, our_var, now);
        if (!tcp_fill(s_station)) { svlog("the Switch closed the farm connection\n"); sw_lost(); break; }
        int kind, n;
        while ((n = ldn_next(&kind, pt, sizeof pt)) != 0) {}   // later SyncNetworks: same seat
        if (jstate == ST_CONNECTED && have_rtt_tmpl && have_host_var && tick - rtt_tick >= 10) {   // maybe_originate_rtt
            rtt_tick = tick;
            uint8_t out[32];
            send1(PROTO_RTT, out, build_rtt_request(out, rtt_tmpl, ++rtt_systime), -1, SESSION_VAR, our_var, 0, 0, j_host_var, -1);
        }
        if (jstate == ST_NET && have_host_var && join_sent_tick >= 0 && tick - join_sent_tick >= 30) {   // maybe_repeat_join
            join_sent_tick = tick;
            send_join();
        }
        Sin from; OrbisNetSocklen_t fl = sizeof from;
        int r = sceNetRecvfrom(s_udp, buf, sizeof buf, 0, (OrbisNetSockaddr *)&from, &fl);
        if (r > 0 && memcmp(from.addr, me, 4)) {
            busy = 1;
            PiaHeader h;
            int k = pia_decode(&crypto, from.addr, buf, r, &h, pt, sizeof pt);
            if (k >= 0) {
                if (h.footer == 2 && h.dst != 0 && h.dst != SESSION_VAR && h.dst != 0xffff) {   // learn_ids
                    our_var = h.dst; j_host_var = h.src; have_host_var = 1;
                }
                PiaMsg m[32]; int used, cnt = pia_parse_messages(pt, k, m, 32, &used);
                for (int i = 0; i < cnt; i++) join_rx(&m[i], tick, now);
            }
        }
        if (!busy) sceKernelUsleep(2000);
    }
    if (have_host_var && s_station >= 0) {   // leave properly so the Switch frees the seat
        uint8_t lv[22];
        lv[0] = 3; rnd_bytes(lv + 1, 4); ldn_constant_id(our_mac, lv + 5);
        lv[13] = our_var >> 8; lv[14] = (uint8_t)our_var; lv[15] = 0; memcpy(lv + 16, me, 4);
        lv[20] = PIA_PORT >> 8; lv[21] = PIA_PORT & 0xff;
        for (int i = 0; i < 3; i++) { send1(PROTO_SESSION, lv, 22, -1, j_host_var, our_var, 0, 0, j_host_var, -1); sceKernelUsleep(100000); }
    }
}

// ------------------------------------------------------------------ API
static void *worker(void *arg) {
    if (g_join_mode) join_loop(); else host_loop();
    sclose(&s_udp); sclose(&s_relay_udp); sclose(&s_relay_tcp); sclose(&s_station);
    have_crypto = 0;
    return 0;
}

static void start(int join_mode) {
    if (!g_started) { scePthreadMutexInit(&g_lock, NULL, "svb_sw"); g_started = 1; }
    pktid_mesh = pktid_host = 1;
    if (!join_mode) nonce = (uint64_t)rnd() << 32 | rnd();
    g_join_mode = join_mode;
    gs_free(&gs);
    g_run = 1;
    scePthreadCreate(&g_thread, NULL, worker, NULL, "svbridge_switch");
}

void sw_stop(void) {
    if (!g_run) return;
    g_run = 0;
    scePthreadJoin(g_thread, NULL);
}

void sw_host_start(void) {
    sw_stop();
    memcpy(info, ADVERT_TEMPLATE, sizeof info);
    have_join = seated = 0; guest_var = 0; next_net = next_update = 0; tcpbuf_n = 0;
    s_relay_udp = udp_open(LDN_PORT);
    s_relay_tcp = tcp_listen(LDN_PORT);
    s_udp = udp_open(PIA_PORT);
    if (s_relay_udp < 0 || s_relay_tcp < 0 || s_udp < 0) {
        svlog("Switch hosting unavailable (ports %d/%d)\n", LDN_PORT, PIA_PORT);
        sclose(&s_relay_udp); sclose(&s_relay_tcp); sclose(&s_udp);
        return;
    }
    start(0);
    svlog("answering Switch scans (ldn_mitm, port %d)\n", LDN_PORT);
}

static int parse_advert(const uint8_t *ni, SwFarm *f) {
    int nl = ni[0x286]; if (nl > 0x40) nl = 0x40;
    if (nl > 63) nl = 63;
    memcpy(f->host, ni + 0x288, nl); f->host[nl] = 0;
    int end = OFF_ADVERTISE_DATA + (ni[0x26a] | ni[0x26b] << 8);
    if (end > ADV_MAX || end < ADV_TEXT) return 0;
    char t[0x200]; int tn = end - ADV_TEXT;
    memcpy(t, ni + ADV_TEXT, tn); t[tn] = 0;
    f->farmName[0] = f->farmhands[0] = 0; f->farmType = 0; f->date = 1; f->newFarmhands = 1;
    for (char *p = t; p && *p;) {
        char *k = p, *e = strchr(p, '\n');
        if (!e) break;
        *e = 0; char *v = e + 1; e = strchr(v, '\n');
        if (e) { *e = 0; p = e + 1; } else p = 0;
        if (!strcmp(k, "farmName")) snprintf(f->farmName, sizeof f->farmName, "%s", v);
        else if (!strcmp(k, "farmhands")) snprintf(f->farmhands, sizeof f->farmhands, "%s", v);
        else if (!strcmp(k, "farmType")) f->farmType = atoi(v);
        else if (!strcmp(k, "date")) f->date = atoi(v);
        else if (!strcmp(k, "newFarmhands")) f->newFarmhands = !strcmp(v, "True");
    }
    return f->farmName[0] != 0;
}

int sw_scan(SwFarm *out, int max, const char *skip_ip) {
    static uint8_t buf[4096], ni[NETWORK_INFO_SIZE + 16];
    int s = udp_open(0), cnt = 0;
    if (s < 0) return 0;
    uint8_t skip[4] = {0}, bc[2][4] = {{255, 255, 255, 255}}, any[4] = {192, 168, 0, 1}, mine[4];
    if (skip_ip) sceNetInetPton(ORBIS_NET_AF_INET, skip_ip, skip);
    if (local_ip_for(any, mine)) { memcpy(bc[1], mine, 3); bc[1][3] = 255; }
    uint8_t scan[12];
    int sn = ldn_build(scan, LDN_SCAN, 0, 0);
    for (int round = 0; round < 2; round++) {
        for (int t = 0; t < 2 + g_npeers; t++) {
            Sin to = sin_of(t < 2 ? bc[t] : g_peers[t - 2], LDN_PORT);
            sceNetSendto(s, scan, sn, 0, (OrbisNetSockaddr *)&to, sizeof to);
        }
        if (round == 0) sweep(s, scan, sn, LDN_PORT);   // 255 x 12 bytes: finds Switches broadcasts miss
        double end = now_ms() + 700;
        while (now_ms() < end) {
            Sin from; OrbisNetSocklen_t fl = sizeof from;
            int r = sceNetRecvfrom(s, buf, sizeof buf, 0, (OrbisNetSockaddr *)&from, &fl);
            if (r < 12) { sceKernelUsleep(5000); continue; }
            uint32_t magic = buf[0] | buf[1] << 8 | buf[2] << 16 | (uint32_t)buf[3] << 24;
            if (magic != LDN_MAGIC || buf[4] != LDN_SCAN_RESP || !memcmp(from.addr, skip, 4)) continue;
            int ln = buf[6] | buf[7] << 8;
            if (12 + ln > r) continue;
            int n = buf[5] ? ldn_expand_rle(buf + 12, ln, ni, sizeof ni) : (ln <= (int)sizeof ni ? (memcpy(ni, buf + 12, ln), ln) : -1);
            if (n != NETWORK_INFO_SIZE) continue;
            if (!memcmp(ni + 116, "PC Host", 8)) continue;   // a PC bridge hosting: listed through the PC link
            int dup = 0;
            for (int i = 0; i < cnt; i++) dup |= !memcmp(out[i].ip, from.addr, 4);
            if (dup || cnt >= max) continue;
            if (parse_advert(ni, &out[cnt])) {
                memcpy(out[cnt].ip, from.addr, 4);
                learn_peer(from.addr);
                svlog("Switch farm '%s' (host %s) at %d.%d.%d.%d\n", out[cnt].farmName, out[cnt].host,
                     from.addr[0], from.addr[1], from.addr[2], from.addr[3]);
                cnt++;
            }
        }
    }
    sceNetSocketClose(s);
    return cnt;
}

int sw_join(const SwFarm *f) {
    sw_stop();
    memcpy(peer_ip, f->ip, 4);
    if (!local_ip_for(peer_ip, me)) { svlog("no route to the Switch\n"); return 0; }
    s_station = sceNetSocket("svb_station", ORBIS_NET_AF_INET, ORBIS_NET_SOCK_STREAM, 0);
    Sin a = sin_of(peer_ip, LDN_PORT);
    if (s_station < 0 || sceNetConnect(s_station, (OrbisNetSockaddr *)&a, sizeof a) < 0) {
        svlog("can't reach the Switch farm\n"); sclose(&s_station); return 0;
    }
    uint8_t pkt[96];
    sceNetSend(s_station, pkt, ldn_connect_packet(pkt, me, user_name()), 0);
    opt(s_station, SO_NBIO, 1);
    tcpbuf_n = 0;
    static uint8_t ni[8192];
    int synced = 0;
    for (double end = now_ms() + 3000; !synced && now_ms() < end;) {
        if (!tcp_fill(s_station)) break;
        int kind, n;
        while (!synced && (n = ldn_next(&kind, ni, sizeof ni)) != 0)
            if (n > 0x21 && kind == LDN_SYNC_NETWORK) { pia_crypto_init(&crypto, ni + 0x10); have_crypto = synced = 1; }
        if (!synced) sceKernelUsleep(10000);
    }
    if (!synced) { svlog("the Switch did not seat us (no SyncNetwork)\n"); sclose(&s_station); return 0; }
    s_udp = udp_open(PIA_PORT);
    if (s_udp < 0) { sclose(&s_station); have_crypto = 0; return 0; }
    ldn_mac(me, our_mac); ldn_constant_id(our_mac, const_id);
    our_var = rnd() % 0xfff0 + 2;   // fresh per join: a host refuses an id it still holds
    rnd_bytes(random4, 4);
    nonce = (uint64_t)rnd() << 32 | rnd();
    jstate = ST_NET; have_host_var = have_rtt_tmpl = 0; memset(host_mac, 0, 6);
    join_sent_tick = -1; rtt_tick = -1e9;
    svlog("seated on the Switch farm '%s'; starting Pia (var %04x)\n", f->farmName, our_var);
    start(1);
    return 1;
}

int sw_send(const uint8_t *msg, int n) {
    if (!g_run) return 0;
    scePthreadMutexLock(&g_lock);
    int ok = gs_send_message(&gs, msg, n);
    scePthreadMutexUnlock(&g_lock);
    return ok;
}
