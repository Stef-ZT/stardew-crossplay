// See pia.h. Every builder mirrors a Python function of the PC bridge; tools/pia_test.c checks them.
#include "pia.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

size_t zstd_safe_decompress(void *dst, size_t dst_len, const void *src, size_t src_len);

static const uint8_t GAME_KEY[16] = {0xdf,0xde,0xe0,0x86,0x6d,0xcf,0x56,0x47,0x3d,0x69,0x37,0xeb,0x56,0x5a,0xf0,0x48};
static const uint8_t PIA_MAGIC[4] = {0x32,0xab,0x98,0x64};
static const uint8_t ZSTD_MAGIC[4] = {0x28,0xb5,0x2f,0xfd};

static void be16(uint8_t *p, uint32_t v) { p[0] = v >> 8; p[1] = v; }
static void be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

// ------------------------------------------------------------------ AES-128 (encrypt only) + GCM
static const uint8_t SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};

static void aes_expand(const uint8_t key[16], uint8_t rk[176]) {
    static const uint8_t rcon[10] = {1,2,4,8,16,32,64,128,0x1b,0x36};
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t t[4]; memcpy(t, rk + (i - 1) * 4, 4);
        if (i % 4 == 0) {
            uint8_t x = t[0];
            t[0] = SBOX[t[1]] ^ rcon[i / 4 - 1]; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[x];
        }
        for (int k = 0; k < 4; k++) rk[i * 4 + k] = rk[(i - 4) * 4 + k] ^ t[k];
    }
}

static uint8_t xt(uint8_t x) { return (uint8_t)(x << 1) ^ (x & 0x80 ? 0x1b : 0); }

static void aes_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) t[i] = SBOX[s[(i + 4 * (i % 4)) % 16]];   // SubBytes + ShiftRows
        if (r < 10)
            for (int c = 0; c < 4; c++) {   // MixColumns
                uint8_t *a = t + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], all = a0 ^ a1 ^ a2 ^ a3;
                a[0] ^= all ^ xt(a0 ^ a1); a[1] ^= all ^ xt(a1 ^ a2); a[2] ^= all ^ xt(a2 ^ a3); a[3] ^= all ^ xt(a3 ^ a0);
            }
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ rk[r * 16 + i];
    }
    memcpy(out, s, 16);
}

static void gf_mul(uint8_t x[16], const uint8_t h[16]) {   // x = x * h in GF(2^128), GCM bit order
    uint8_t z[16] = {0}, v[16];
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        if (x[i >> 3] & (0x80 >> (i & 7))) for (int k = 0; k < 16; k++) z[k] ^= v[k];
        int lsb = v[15] & 1;
        for (int k = 15; k > 0; k--) v[k] = (uint8_t)(v[k] >> 1 | v[k - 1] << 7);
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
}

// GCM, 12-byte nonce, no AAD: crypts n bytes in place; tag over the ciphertext.
static void gcm(const uint8_t rk[176], const uint8_t nonce[12], uint8_t *d, int n, int encrypt, uint8_t tag[16]) {
    uint8_t h[16] = {0}, j[16], ks[16], g[16] = {0};
    aes_block(rk, h, h);
    memcpy(j, nonce, 12); j[12] = j[13] = j[14] = 0; j[15] = 1;
    uint32_t ctr = 1;
    for (int off = 0; off < n; off += 16) {
        int m = n - off < 16 ? n - off : 16;
        uint8_t cb[16]; memcpy(cb, nonce, 12); be32(cb + 12, ++ctr);
        aes_block(rk, cb, ks);
        if (!encrypt) { for (int k = 0; k < m; k++) g[k] ^= d[off + k]; gf_mul(g, h); }
        for (int k = 0; k < m; k++) d[off + k] ^= ks[k];
        if (encrypt) { for (int k = 0; k < m; k++) g[k] ^= d[off + k]; gf_mul(g, h); }
    }
    uint8_t len[16] = {0};
    be32(len + 12, (uint32_t)n * 8);
    for (int k = 0; k < 16; k++) g[k] ^= len[k];
    gf_mul(g, h);
    aes_block(rk, j, ks);
    for (int k = 0; k < 16; k++) tag[k] = g[k] ^ ks[k];
}

uint32_t pia_crc32(const uint8_t *d, size_t n) {
    uint32_t c = 0xffffffff;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int k = 0; k < 8; k++) c = c & 1 ? (c >> 1) ^ 0xedb88320 : c >> 1;
    }
    return ~c;
}

void pia_crypto_init(PiaCrypto *c, const uint8_t ssid[16]) {
    uint8_t rk[176], sk[16];
    memcpy(c->ssid, ssid, 16);
    aes_expand(GAME_KEY, rk);
    aes_block(rk, ssid, sk);           // session key = AES-ECB(game key, ssid)
    aes_expand(sk, c->rk);
    c->net_id = pia_crc32(ssid + 1, 15);
}

static void pia_nonce(const PiaCrypto *c, const uint8_t ip[4], const uint8_t hn[8], uint8_t out[12]) {
    be32(out, c->net_id ^ rd32(ip));
    memcpy(out + 4, hn, 8);
}

int pia_encode(const PiaCrypto *c, const uint8_t ip[4], uint64_t nonce, const PiaSendOpt *o,
               const uint8_t *msgs, int n, uint8_t *out) {
    uint8_t *body = out + 29;
    int len;
    if (o->compress) {
        // A zstd frame of raw blocks: valid zstd any decoder takes, with the Switch's window descriptor.
        // shortcut: no real compression (only the small Net/Session handshake messages are compressed)
        memcpy(body, ZSTD_MAGIC, 4); body[4] = 0x00; body[5] = 0x18;
        len = 6;
        int off = 0;
        do {
            int m = n - off > 8192 ? 8192 : n - off;
            uint32_t bh = (uint32_t)m << 3 | (off + m == n ? 1 : 0);   // raw block, last flag
            body[len] = bh; body[len + 1] = bh >> 8; body[len + 2] = bh >> 16;
            memcpy(body + len + 3, msgs + off, m);
            len += 3 + m; off += m;
        } while (off < n);
    } else {
        memmove(body, msgs, n);
        len = n;
    }
    int footer = 0;
    if (o->footer_var >= 0) { be16(body + len, (uint16_t)o->footer_var); len += 2; footer = 2; }
    int pad = (16 - len % 16) % 16;
    memset(body + len, 0xff, pad);
    len += pad;
    memcpy(out, PIA_MAGIC, 4);
    out[4] = 0x90;
    out[5] = (uint8_t)(pad << 4 | (o->compress ? 1 : 0) | (o->establishing ? 2 : 0));
    be16(out + 6, o->dst); be16(out + 8, o->src); be16(out + 10, o->pktid);
    out[12] = (uint8_t)footer;
    for (int k = 0; k < 8; k++) out[13 + k] = (uint8_t)(nonce >> (56 - 8 * k));
    uint8_t iv[12], tag[16];
    pia_nonce(c, ip, out + 13, iv);
    gcm(c->rk, iv, body, len, 1, tag);
    memcpy(out + 21, tag, 8);
    return 29 + len;
}

int pia_decode(const PiaCrypto *c, const uint8_t ip[4], const uint8_t *dg, int n, PiaHeader *h,
               uint8_t *out, int cap) {
    if (n < 29 || memcmp(dg, PIA_MAGIC, 4)) return -1;
    h->flags = dg[5]; h->dst = rd16(dg + 6); h->src = rd16(dg + 8); h->pktid = rd16(dg + 10); h->footer = dg[12];
    int len = n - 29;
    if (len <= 0 || len % 16 || len > 65536) return -2;
    uint8_t *pt = malloc(len), iv[12], tag[16];
    if (!pt) return -3;
    memcpy(pt, dg + 29, len);
    pia_nonce(c, ip, dg + 13, iv);
    gcm(c->rk, iv, pt, len, 0, tag);
    if (memcmp(tag, dg + 21, 8)) { free(pt); return -4; }   // AES-GCM auth failed
    len -= h->flags >> 4;
    len -= h->footer;
    int r;
    if (len < 0) r = -5;
    else if (h->flags & 1) {
        // padding is cut by count, never by stripping 0xFF: a frame may end in 0xFF
        if (len < 4 || memcmp(pt, ZSTD_MAGIC, 4)) r = -6;
        else {
            size_t z = zstd_safe_decompress(out, cap, pt, len);
            r = z == (size_t)-1 ? -7 : (int)z;
        }
    } else if (len > cap) r = -8;
    else { memcpy(out, pt, len); r = len; }
    free(pt);
    return r;
}

int pia_parse_messages(const uint8_t *d, int n, PiaMsg *out, int max, int *used) {
    int i = 0, cnt = 0, mf = 0, size = -1, proto = -1;
    while (i < n && cnt < max) {
        uint8_t fl = d[i];
        if (fl == 0xff || (fl & 0xe0)) break;
        if (fl == 0 && size < 0) break;
        int j = i + 1;
        if (fl & 1) { if (j >= n) break; mf = d[j++]; }
        if (fl & 2) { if (j + 2 > n) break; size = rd16(d + j); j += 2; }
        if (fl & 4) { if (j >= n) break; proto = d[j++]; }
        if (fl & 8) { if (j + 1 > n) break; j++; }
        if (fl & 0x10) { if (j + 1 > n) break; j++; }
        if (size < 0 || j + size > n) break;
        out[cnt].proto = (uint8_t)proto; out[cnt].msgflags = (uint8_t)mf; out[cnt].p = d + j; out[cnt].n = size;
        cnt++;
        i = j + size;
    }
    *used = i;
    return cnt;
}

int pia_message(uint8_t *out, int proto, const uint8_t *payload, int n, int msgflags) {
    int k = 0;
    out[k++] = 0x06 | (msgflags >= 0 ? 1 : 0);
    if (msgflags >= 0) out[k++] = (uint8_t)msgflags;
    be16(out + k, n); k += 2;
    out[k++] = (uint8_t)proto;
    memmove(out + k, payload, n);
    return k + n;
}

// ------------------------------------------------------------------ ids, ldn_mitm
void ldn_mac(const uint8_t ip[4], uint8_t mac[6]) {   // 02 00 + the IPv4 bytes reversed
    mac[0] = 2; mac[1] = 0; mac[2] = ip[3]; mac[3] = ip[2]; mac[4] = ip[1]; mac[5] = ip[0];
}
void ldn_constant_id(const uint8_t m[6], uint8_t c[8]) {
    c[0] = m[2]; c[1] = m[4]; c[2] = m[5]; c[3] = m[3]; c[4] = m[1]; c[5] = m[0]; c[6] = c[7] = 0;
}
int ldn_build(uint8_t *out, int kind, const uint8_t *payload, int n) {
    uint32_t m = LDN_MAGIC;
    out[0] = m; out[1] = m >> 8; out[2] = m >> 16; out[3] = m >> 24;
    out[4] = (uint8_t)kind; out[5] = 0;
    out[6] = n; out[7] = n >> 8; out[8] = n; out[9] = n >> 8; out[10] = out[11] = 0;
    memcpy(out + 12, payload, n);
    return 12 + n;
}
int ldn_expand_rle(const uint8_t *in, int n, uint8_t *out, int cap) {   // a 0x00 is followed by a count of extra zeros
    int o = 0;
    for (int i = 0; i < n; i++) {
        if (o >= cap) return -1;
        out[o++] = in[i];
        if (in[i] == 0 && ++i < n) {
            if (o + in[i] > cap) return -1;
            memset(out + o, 0, in[i]); o += in[i];
        }
    }
    return o;
}
int ldn_connect_packet(uint8_t *out, const uint8_t ip[4], const char *name) {
    uint8_t node[64] = {0};
    node[0] = ip[3]; node[1] = ip[2]; node[2] = ip[1]; node[3] = ip[0];   // IPv4 as a little-endian u32
    node[4] = 2; node[5] = 0; memcpy(node + 6, node, 4);                  // MAC 02 00 + reversed IP
    node[11] = 1;
    size_t nl = strlen(name); if (nl > 32) nl = 32;
    memcpy(node + 12, name, nl);
    node[46] = 1;   // local communication version 1 (LE)
    int n = ldn_build(out, LDN_CONNECT, node, 64);
    out[8] = out[9] = 0;   // as pia_tap.build_connect sends it (the Switch accepts it)
    return n;
}

// ------------------------------------------------------------------ Net, RTT
static int net_station(uint8_t *o, const uint8_t *ip, int rank) {
    memset(o, 0, 22);
    o[1] = (uint8_t)rank;
    if (ip) { memcpy(o + 4, ip, 4); be16(o + 20, PIA_PORT); }
    return 22;
}
int build_net_conn_request(uint8_t *out, uint32_t seq, uint16_t host_var, const uint8_t host_mac[6],
                           uint32_t network_id, const uint8_t (*ips)[4], int nips, int max_stations) {
    int k = 0;
    out[k++] = 1; out[k++] = 0x11; be16(out + k, max_stations * 22); k += 2;
    be32(out + k, seq); k += 4;
    be16(out + k, host_var); k += 2;
    ldn_constant_id(host_mac, out + k); k += 8;
    be32(out + k, 0); be32(out + k + 4, network_id); k += 8;
    out[k++] = 1;
    be16(out + k, max_stations); k += 2;
    out[k++] = 0;
    for (int i = 0; i < max_stations; i++) k += net_station(out + k, i < nips ? ips[i] : 0, i < nips ? i : 0xff);
    return k;
}
int build_net_response(uint8_t *out, uint32_t seq) { out[0] = 1; out[1] = 0x12; out[2] = out[3] = 0; be32(out + 4, seq); return 8; }
int build_net_property_ack(uint8_t *out, uint32_t seq) { out[0] = 1; out[1] = 0x51; out[2] = out[3] = 0; be32(out + 4, seq); return 8; }
int build_rtt_response(uint8_t *out, const uint8_t *req, int n) {
    memset(out, 0, 21); memcpy(out, req, n < 21 ? n : 21); out[0] = 1; return 21;
}
int build_rtt_request(uint8_t *out, const uint8_t tmpl[21], uint64_t systime) {
    memcpy(out, tmpl, 21); out[0] = 0;
    for (int k = 0; k < 8; k++) out[8 + k] = (uint8_t)(systime >> (8 * k));   // little-endian
    return 21;
}

// ------------------------------------------------------------------ Session
int parse_session_join(const uint8_t *p, int n, SessionJoin *j) {
    if (n < 2 || p[0] != 0) return 0;
    int np = p[1], pos = 2;
    if (np > 32 || pos + np * 2 + 2 + 4 + 8 + 2 + 2 + 32 + 8 + 2 + 2 > n) return 0;
    j->nprotocols = np;
    for (int i = 0; i < np; i++) { j->protocols[i][0] = p[pos + 2 * i]; j->protocols[i][1] = p[pos + 2 * i + 1]; }
    pos += np * 2 + 2 + 4;                        // protocols, app_ver, random4
    memcpy(j->source_cid, p + pos, 8); pos += 8;
    j->source_var = rd16(p + pos); pos += 2;
    pos += 2;                                     // NAT mapping, private IPv6
    memcpy(j->token, p + pos, 32); pos += 32;
    pos += 8 + 2;                                 // destination constant id, var
    j->num_players = p[pos]; j->num_participants = p[pos + 1]; pos += 2;
    if (pos >= n || p[pos] != 0) return 0;
    pos++;
    if (pos + 6 > n) return 0;
    memcpy(j->ip, p + pos, 4); j->port = rd16(p + pos + 4); pos += 6;
    int start = pos;
    for (int i = 0; i < j->num_players; i++) {   // PlayerInfo: id16, name size u32, encoding, name
        if (pos + 21 > n) return 0;
        uint32_t ns = rd32(p + pos + 16);
        if (ns > 40 || pos + 21 + (int)ns > n) return 0;
        pos += 21 + ns;
    }
    if (pos != n || pos - start > (int)sizeof j->players) return 0;
    j->players_len = pos - start;
    memcpy(j->players, p + start, j->players_len);
    return 1;
}

static const uint8_t DEFAULT_PLAYER_ID[16] = {0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0};

int build_session_join(uint8_t *out, const uint8_t src_mac6[6], uint16_t src_var, const uint8_t src_ip[4],
                       const uint8_t dst_mac6[6], uint16_t dst_var, const char *name, const uint8_t random4[4],
                       const uint8_t (*protocols)[2], int nprotocols, const uint8_t app_ver[2],
                       const uint8_t *token, int ntoken) {
    int k = 0;
    out[k++] = 0; out[k++] = (uint8_t)nprotocols;
    for (int i = 0; i < nprotocols; i++) { out[k++] = protocols[i][0]; out[k++] = protocols[i][1]; }
    out[k++] = app_ver[0]; out[k++] = app_ver[1];
    memcpy(out + k, random4, 4); k += 4;
    memcpy(out + k, src_mac6, 6); out[k + 6] = out[k + 7] = 0; k += 8;
    be16(out + k, src_var); k += 2;
    out[k++] = 0; out[k++] = 0;
    memset(out + k, 0, 32); memcpy(out + k, token, ntoken > 32 ? 32 : ntoken); k += 32;
    memcpy(out + k, dst_mac6, 6); out[k + 6] = out[k + 7] = 0; k += 8;
    be16(out + k, dst_var); k += 2;
    out[k++] = 1; out[k++] = 1;
    out[k++] = 0; memcpy(out + k, src_ip, 4); k += 4; be16(out + k, PIA_PORT); k += 2;
    size_t nl = strlen(name); if (nl > 20) nl = 20;
    memcpy(out + k, DEFAULT_PLAYER_ID, 16); k += 16;
    be32(out + k, (uint32_t)nl); k += 4;
    out[k++] = 1;
    memcpy(out + k, name, nl); k += nl;
    return k;
}

int build_session_join_response(uint8_t *out, const SessionJoin *j, const uint8_t host_cid[8],
                                uint16_t host_var, const uint8_t random4[4]) {
    int ver = 7, k = 0;
    for (int i = 0; i < j->nprotocols; i++) if (j->protocols[i][0] == PROTO_SESSION) ver = j->protocols[i][1];
    out[k++] = 2; out[k++] = PROTO_SESSION; out[k++] = (uint8_t)ver; out[k++] = 1;
    memset(out + k, 0, 4); k += 4;
    memcpy(out + k, random4, 4); k += 4;
    memcpy(out + k, host_cid, 8); k += 8;
    be16(out + k, host_var); k += 2;
    memcpy(out + k, j->source_cid, 8); k += 8;
    be16(out + k, j->source_var); k += 2;
    out[k++] = 1; be16(out + k, 1); k += 2; out[k++] = 0; out[k++] = 0;
    return k;
}

static int session_station(uint8_t *o, const uint8_t cid[8], uint16_t var, const uint8_t ip[4], uint16_t port,
                           int index, int join_order, const uint8_t token[32], int nplayers, int nparticipants,
                           const uint8_t *players, int players_len) {
    int k = 0;
    memcpy(o, cid, 8); k += 8;
    be16(o + k, var); k += 2;
    memcpy(o + k, ip, 4); k += 4; be16(o + k, port); k += 2;
    o[k++] = (uint8_t)index;
    be16(o + k, join_order); k += 2;
    o[k++] = 0; o[k++] = 0;
    memcpy(o + k, token, 32); k += 32;
    o[k++] = (uint8_t)nplayers; o[k++] = (uint8_t)nparticipants;
    o[k++] = 0; o[k++] = 0;
    memcpy(o + k, players, players_len); k += players_len;
    return k;
}

int build_session_update(uint8_t *out, const SessionJoin *j, const uint8_t host_cid[8], uint16_t host_var,
                         const uint8_t host_ip[4], const char *host_name, uint16_t update_seq) {
    int k = 0;
    out[k++] = 5; be16(out + k, update_seq); k += 2; out[k++] = 1; out[k++] = 0; be16(out + k, 3); k += 2;
    memcpy(out + k, host_cid, 8); k += 8;
    be16(out + k, host_var); k += 2;
    out[k++] = 2; out[k++] = 0;
    be16(out + k, 1); k += 2;            // sequence id
    be16(out + k, update_seq); k += 2;
    memset(out + k, 0, 4); k += 4;
    uint8_t hp[64]; int hn = 0;
    size_t nl = strlen(host_name);
    memcpy(hp, DEFAULT_PLAYER_ID, 16); hn += 16; be32(hp + hn, (uint32_t)nl); hn += 4; hp[hn++] = 1;
    memcpy(hp + hn, host_name, nl); hn += nl;
    k += session_station(out + k, host_cid, host_var, host_ip, PIA_PORT, 0, 0, j->token, 1, 1, hp, hn);
    k += session_station(out + k, j->source_cid, j->source_var, j->ip, j->port, 1, 1, j->token,
                         j->num_players, j->num_participants, j->players, j->players_len);
    return k;
}

int build_session_leave_response(uint8_t *out, const uint8_t *req, int n, const uint8_t random4[4]) {
    if ((n != 0x16 && n != 0x22) || req[0] != 3) return 0;
    out[0] = 4; memcpy(out + 1, random4, 4); memcpy(out + 5, req + 5, 10);
    return 15;
}

// ------------------------------------------------------------------ Reliable game stream
// reliable.ReliableLink(start=0xFFF0, rto_bootstrap_ms=150, rto_ceil_ms=600, rtt_jitter_k=4.0,
// rto_backoff=1.5, dup_nack_threshold=2), as GameStream in sv_join.py uses it.
#define START 0xFFF0
#define FRAG 1199
#define FLAGSA_DATA 0x07
#define FLAGSA_INIT 0x0f
static int seq_lt(uint16_t a, uint16_t b) { uint16_t d = (uint16_t)(b - a); return d != 0 && d < 0x8000; }

void gs_init(GameStream *g) {
    memset(g, 0, sizeof *g);
    g->out_seq = g->window_lo = g->recv_next = START;
    g->peer_gap = -1;
    g->last_ack = -1e9;
}

void gs_free(GameStream *g) {
    for (int i = 0; i < RL_RING; i++) { free(g->tx[i].inner); free(g->rx[i].d); }
    while (g->pend_head) { Pend *p = g->pend_head; g->pend_head = p->next; free(p); }
    free(g->partial);
    gs_init(g);
}

int gs_outstanding(const GameStream *g) {
    int n = 0;
    for (uint16_t s = g->window_lo; s != g->out_seq; s++) {
        const RlEntry *e = &g->tx[s % RL_RING];
        if (e->used && !e->acked) n++;
    }
    return n;
}

static uint16_t send_low(const GameStream *g) { return g->window_lo != g->out_seq ? g->window_lo : g->out_seq; }

static int cmp_d(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static double median_rtt(const GameStream *g) {
    double s[7]; memcpy(s, g->rtt, sizeof s);
    qsort(s, g->nrtt, sizeof(double), cmp_d);
    return s[g->nrtt / 2];
}
static double rto(const GameStream *g) {
    double r;
    if (g->nrtt) {
        double m = median_rtt(g), mad = 0;
        for (int i = 0; i < g->nrtt; i++) mad += g->rtt[i] > m ? g->rtt[i] - m : m - g->rtt[i];
        r = 33 + 1.4 * m + 4.0 * mad / g->nrtt;
    } else r = 150;
    return r < 600 ? r : 600;
}
static void add_rtt(GameStream *g, double ms) {
    if (ms < 0) return;
    if (g->nrtt == 7) { memmove(g->rtt, g->rtt + 1, 6 * sizeof(double)); g->nrtt = 6; }
    g->rtt[g->nrtt++] = ms;
}

static void on_ack(GameStream *g, uint16_t ack_id, const uint8_t mask[16], double now) {
    int any = 0;
    for (int k = 0; k < 16; k++) any |= mask[k];
    for (uint16_t s = g->window_lo; s != g->out_seq; s++) {
        RlEntry *e = &g->tx[s % RL_RING];
        if (!e->used || e->acked) continue;
        int arrived = seq_lt(s, ack_id);
        if (!arrived && any) {
            uint16_t i = (uint16_t)(s - ack_id - 1);
            arrived = i < 128 && (mask[i >> 3] >> (i & 7) & 1);
        }
        if (arrived) {
            if (e->resends == 0) add_rtt(g, now - e->last_tx);
            e->acked = 1;
        }
    }
    while (g->window_lo != g->out_seq && g->tx[g->window_lo % RL_RING].used && g->tx[g->window_lo % RL_RING].acked) {
        RlEntry *e = &g->tx[g->window_lo % RL_RING];
        free(e->inner); memset(e, 0, sizeof *e);
        g->window_lo++;
    }
    RlEntry *h = &g->tx[ack_id % RL_RING];
    int pending = g->window_lo != g->out_seq && !seq_lt(ack_id, g->window_lo) && seq_lt(ack_id, g->out_seq);
    if (any && pending && h->used && !h->acked) {
        if (ack_id == g->peer_gap) g->gap_nacks++;
        else { g->peer_gap = ack_id; g->gap_nacks = 1; }
    } else { g->peer_gap = -1; g->gap_nacks = 0; }
}

static int build_reliable(uint8_t *out, uint8_t flags, uint16_t seq, uint16_t ack, const uint8_t *inner, int n) {
    out[0] = flags; be16(out + 1, n); be16(out + 3, seq); be16(out + 5, ack); out[7] = 0;
    memcpy(out + 8, inner, n);
    return 8 + n;
}

void gs_on_frame(GameStream *g, const uint8_t *p, int n, double now,
                 void (*deliver)(void *ctx, const uint8_t *msg, int n), void *ctx) {
    if (n < 8) return;
    uint8_t flags = p[0];
    int ln = rd16(p + 1);
    uint16_t seq = rd16(p + 3);
    const uint8_t *pl = p + 8;
    if (ln > n - 8) ln = n - 8;
    if (flags == 0) {   // the peer acking our stream: <stream> 01 <next:2> <mask:16>
        if (ln < 4) return;
        uint8_t mask[16] = {0};
        memcpy(mask, pl + 4, ln - 4 > 16 ? 16 : ln - 4);
        on_ack(g, rd16(pl + 2), mask, now);
        return;
    }
    g->ack_pending = 1;
    if (seq != g->recv_next) {   // buffer across a gap
        uint16_t d = (uint16_t)(seq - g->recv_next);
        RlRecv *r = &g->rx[seq % RL_RING];
        if (seq_lt(g->recv_next, seq) && d < RL_RING && !r->used && (r->d = malloc(ln ? ln : 1))) {
            memcpy(r->d, pl, ln); r->n = ln; r->used = 1;
        }
        return;
    }
    const uint8_t *chunk = pl; int cn = ln; uint8_t *own = 0;
    for (;;) {
        g->recv_next++;
        if (cn >= 1) {
            if (g->partial_n + cn > g->partial_cap) {
                int cap = (g->partial_n + cn) * 2;
                uint8_t *np = realloc(g->partial, cap);
                if (np) { g->partial = np; g->partial_cap = cap; }
            }
            if (g->partial_n + cn - 1 <= g->partial_cap) { memcpy(g->partial + g->partial_n, chunk + 1, cn - 1); g->partial_n += cn - 1; }
            if (chunk[0] == 1) { deliver(ctx, g->partial, g->partial_n); g->partial_n = 0; }
        }
        free(own);
        RlRecv *r = &g->rx[g->recv_next % RL_RING];
        if (!r->used) break;
        chunk = own = r->d; cn = r->n; r->used = 0; r->d = 0;
    }
}

int gs_send_message(GameStream *g, const uint8_t *msg, int n) {
    int off = 0;
    do {
        int m = n - off > FRAG ? FRAG : n - off;
        Pend *p = malloc(sizeof(Pend) + m + 1);
        if (!p) return 0;
        p->next = 0;
        p->flags = g->sent_any ? FLAGSA_DATA : FLAGSA_INIT;   // the first frame opens the stream
        g->sent_any = 1;
        p->inner[0] = off + m == n ? 1 : 0;
        memcpy(p->inner + 1, msg + off, m);
        p->n = m + 1;
        if (g->pend_tail) g->pend_tail->next = p; else g->pend_head = p;
        g->pend_tail = p;
        off += m;
    } while (off < n);
    return 1;
}

void gs_due(GameStream *g, double now, void (*emit)(void *ctx, const uint8_t *p, int n, int msgflags), void *ctx) {
    uint8_t buf[8 + FRAG + 1];
    double base = rto(g);
    for (uint16_t s = g->window_lo; s != g->out_seq; s++) {
        RlEntry *e = &g->tx[s % RL_RING];
        if (!e->used || e->acked) continue;
        int due;
        if (s == g->peer_gap && g->gap_nacks >= 2 &&
            (e->resends == 0 || now - e->last_tx >= (g->nrtt && median_rtt(g) > 25 ? median_rtt(g) : 25))) {
            due = 1; g->gap_nacks = 0;
        } else {
            double eff = base;
            for (uint32_t i = 0; i < e->resends && eff < 600; i++) eff *= 1.5;
            due = now - e->last_tx >= (eff < 600 ? eff : 600);
        }
        if (due) {
            e->last_tx = now; e->resends++;
            emit(ctx, buf, build_reliable(buf, e->flags, s, send_low(g), e->inner, e->n), 0x20);
        }
    }
    while (g->pend_head && gs_outstanding(g) < 64 && (uint16_t)(g->out_seq - g->window_lo) < RL_RING - 1) {
        Pend *p = g->pend_head;
        g->pend_head = p->next; if (!g->pend_head) g->pend_tail = 0;
        uint16_t s = g->out_seq++;
        RlEntry *e = &g->tx[s % RL_RING];
        e->used = 1; e->acked = 0; e->flags = p->flags; e->n = p->n; e->resends = 0; e->last_tx = now;
        e->inner = malloc(p->n);
        if (e->inner) memcpy(e->inner, p->inner, p->n);
        else { e->acked = 1; }   // out of memory: the frame is lost, the stream stalls rather than crash
        emit(ctx, buf, build_reliable(buf, p->flags, s, send_low(g), p->inner, p->n), -1);
        free(p);
    }
}

int gs_ack_due(GameStream *g, double now) {   // ack within 10 ms, also when no more data follows
    if (!g->ack_pending || now - g->last_ack < 10) return 0;
    g->ack_pending = 0; g->last_ack = now;
    return 1;
}

int gs_ack_item(const GameStream *g, uint8_t *out) {
    uint8_t ack[20] = {0, 1};
    be16(ack + 2, g->recv_next);
    return build_reliable(out, 0, START, send_low(g), ack, 20);
}

// ------------------------------------------------------------------ advert
void advert_apply_lobby(uint8_t *info, const char *lobby) {   // sv_join.apply_lobby: a farm into the advert copied from a Switch farm
    char text[600], kv[2048];
    snprintf(text, sizeof text, "%s", lobby);
    char *name = text, *pairs = strchr(text, '\n');
    if (!pairs) return;
    *pairs++ = 0;
    size_t nl = strlen(name); if (nl > 0x40) nl = 0x40;
    info[0x286] = (uint8_t)nl;
    memset(info + 0x288, 0, 0x40); memcpy(info + 0x288, name, nl);
    int adv = info[0x26a] | info[0x26b] << 8, end = OFF_ADVERTISE_DATA + adv;
    if (end > ADV_MAX || end < ADV_TEXT) return;
    // rebuild "key\nvalue\n..." keeping the template's keys and order; protocolVersion stays the Switch's
    char old[0x200]; int on = end - ADV_TEXT;
    memcpy(old, info + ADV_TEXT, on); old[on] = 0;
    int k = 0;
    char *p = old;
    while (p && *p) {
        char *key = p, *e = strchr(p, '\n');
        if (!e) break;
        *e = 0; p = e + 1;
        char *val = p; e = strchr(p, '\n');
        if (e) { *e = 0; p = e + 1; } else p = 0;
        const char *nv = 0;
        if (strcmp(key, "protocolVersion"))   // find key in our pairs
            for (char *q = pairs; q && *q;) {
                char *qk = q, *qe = strchr(q, '\n');
                if (!qe) break;
                char *qv = qe + 1, *qn = strchr(qv, '\n');
                int kl = (int)(qe - qk);
                if ((int)strlen(key) == kl && !strncmp(qk, key, kl)) {
                    static char vb[300]; int vl = qn ? (int)(qn - qv) : (int)strlen(qv);
                    if (vl > 299) vl = 299;
                    memcpy(vb, qv, vl); vb[vl] = 0; nv = vb; break;
                }
                q = qn ? qn + 1 : 0;
            }
        k += snprintf(kv + k, sizeof kv - k, "%s\n%s", key, nv ? nv : val);
        if (p) k += snprintf(kv + k, sizeof kv - k, "\n");
        if (k >= (int)sizeof kv) { k = sizeof kv - 1; break; }
    }
    if (k > ADV_MAX - ADV_TEXT) k = ADV_MAX - ADV_TEXT;
    memset(info + ADV_TEXT, 0, ADV_MAX - ADV_TEXT);
    memcpy(info + ADV_TEXT, kv, k);
    int sz = ADV_TEXT + k - OFF_ADVERTISE_DATA;
    info[0x26a] = (uint8_t)sz; info[0x26b] = (uint8_t)(sz >> 8);
}

