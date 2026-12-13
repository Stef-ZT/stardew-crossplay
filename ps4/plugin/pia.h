// Stardew (Switch) Pia over ldn_mitm, the C port of the PC bridge (sv_join.py, pia_crypto.py,
// pia/{pia_connect,reliable,ldn_mitm}.py). Pure code, no sockets: builds on Linux for the
// tests (tools/pia_test.c, checked against the Python) and in the PS4 plugin (sw.c).
#pragma once
#include <stdint.h>
#include <stddef.h>

#define PIA_PORT 12345
#define LDN_PORT 11452
#define LDN_MAGIC 0x11451400u
enum { LDN_SCAN = 0, LDN_SCAN_RESP = 1, LDN_CONNECT = 2, LDN_SYNC_NETWORK = 3 };
#define NETWORK_INFO_SIZE 0x480
#define OFF_ADVERTISE_DATA 0x26c
#define ADV_TEXT 0x2c8
#define ADV_MAX (OFF_ADVERTISE_DATA + 0x180)
enum { PROTO_NET = 1, PROTO_RTT = 3, PROTO_RELIABLE = 10, PROTO_SESSION = 13 };
#define SESSION_VAR 0x0001

// ------------------------------------------------------------------ crypto
typedef struct { uint8_t ssid[16], rk[176]; uint32_t net_id; } PiaCrypto;
void pia_crypto_init(PiaCrypto *c, const uint8_t ssid[16]);
uint32_t pia_crc32(const uint8_t *d, size_t n);

// One encrypted datagram. ip = the sender's IPv4 as 4 bytes (network order).
typedef struct { int compress, establishing; int footer_var; /* -1: none */ uint16_t dst, src, pktid; } PiaSendOpt;
// items: concatenated Pia messages (pia_message). Returns datagram length into out (>= n + 64 bytes).
int pia_encode(const PiaCrypto *c, const uint8_t ip[4], uint64_t nonce, const PiaSendOpt *o,
               const uint8_t *msgs, int n, uint8_t *out);
typedef struct { uint8_t flags, footer; uint16_t dst, src, pktid; } PiaHeader;
// -> plaintext length (decompressed, padding and footer cut) into out (cap bytes), or < 0
int pia_decode(const PiaCrypto *c, const uint8_t ip[4], const uint8_t *dg, int n, PiaHeader *h,
               uint8_t *out, int cap);

typedef struct { uint8_t proto, msgflags; const uint8_t *p; int n; } PiaMsg;
int pia_parse_messages(const uint8_t *d, int n, PiaMsg *out, int max, int *used);
// msgflags < 0: none. Returns bytes written.
int pia_message(uint8_t *out, int proto, const uint8_t *payload, int n, int msgflags);

// lobby: "host\nkey\nvalue\n..." (the mod's lobby.txt format)
void advert_apply_lobby(uint8_t *info, const char *lobby);

// ------------------------------------------------------------------ ids and builders
void ldn_mac(const uint8_t ip[4], uint8_t mac[6]);
void ldn_constant_id(const uint8_t mac[6], uint8_t cid[8]);
int ldn_build(uint8_t *out, int kind, const uint8_t *payload, int n);   // uncompressed
int ldn_expand_rle(const uint8_t *in, int n, uint8_t *out, int cap);
int ldn_connect_packet(uint8_t *out, const uint8_t ip[4], const char *name);   // 76 bytes

int build_net_conn_request(uint8_t *out, uint32_t seq, uint16_t host_var, const uint8_t host_mac[6],
                           uint32_t network_id, const uint8_t (*ips)[4], int nips, int max_stations);
int build_net_response(uint8_t *out, uint32_t seq);
int build_net_property_ack(uint8_t *out, uint32_t seq);
int build_rtt_response(uint8_t *out, const uint8_t *req, int n);
int build_rtt_request(uint8_t *out, const uint8_t tmpl[21], uint64_t systime);

typedef struct {
    uint8_t protocols[32][2]; int nprotocols;
    uint8_t source_cid[8]; uint16_t source_var;
    uint8_t token[32];
    uint8_t ip[4]; uint16_t port;
    uint8_t num_players, num_participants;
    uint8_t players[256]; int players_len;   // PlayerInfo entries as sent
} SessionJoin;
int parse_session_join(const uint8_t *p, int n, SessionJoin *j);   // 1 ok
int build_session_join(uint8_t *out, const uint8_t src_mac6[6], uint16_t src_var, const uint8_t src_ip[4],
                       const uint8_t dst_mac6[6], uint16_t dst_var, const char *name, const uint8_t random4[4],
                       const uint8_t (*protocols)[2], int nprotocols, const uint8_t app_ver[2],
                       const uint8_t *token, int ntoken);
int build_session_join_response(uint8_t *out, const SessionJoin *j, const uint8_t host_cid[8],
                                uint16_t host_var, const uint8_t random4[4]);
int build_session_update(uint8_t *out, const SessionJoin *j, const uint8_t host_cid[8], uint16_t host_var,
                         const uint8_t host_ip[4], const char *host_name, uint16_t update_seq);
int build_session_leave_response(uint8_t *out, const uint8_t *req, int n, const uint8_t random4[4]);

// ------------------------------------------------------------------ Reliable (proto 10) game stream
#define RL_RING 1024
typedef struct { uint8_t used, acked, flags; uint16_t n; uint32_t resends; double last_tx; uint8_t *inner; } RlEntry;
typedef struct { uint8_t used; uint16_t n; uint8_t *d; } RlRecv;
typedef struct Pend { struct Pend *next; uint8_t flags; uint16_t n; uint8_t inner[]; } Pend;
typedef struct {
    uint16_t out_seq, window_lo, recv_next;
    RlEntry tx[RL_RING];
    RlRecv rx[RL_RING];
    double rtt[7]; int nrtt;
    int peer_gap, gap_nacks;   // peer_gap -1: none
    Pend *pend_head, *pend_tail;
    int sent_any, ack_pending;
    double last_ack;
    uint8_t *partial; int partial_n, partial_cap;
} GameStream;
void gs_init(GameStream *g);
void gs_free(GameStream *g);
// A received proto-10 payload; complete Stardew messages go to deliver().
void gs_on_frame(GameStream *g, const uint8_t *p, int n, double now_ms,
                 void (*deliver)(void *ctx, const uint8_t *msg, int n), void *ctx);
int gs_send_message(GameStream *g, const uint8_t *msg, int n);   // queue: 0 on out of memory
int gs_outstanding(const GameStream *g);
// Proto-10 payloads to send now (retransmits, then new frames up to 64 in flight):
// emit(ctx, payload, n, msgflags) with msgflags 0x20 on a resend, -1 otherwise.
void gs_due(GameStream *g, double now_ms, void (*emit)(void *ctx, const uint8_t *p, int n, int msgflags), void *ctx);
int gs_ack_due(GameStream *g, double now_ms);
int gs_ack_item(const GameStream *g, uint8_t *out);   // msgflags 0x40
