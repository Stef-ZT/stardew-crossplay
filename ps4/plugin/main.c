// svbridge: Stardew Valley PS4 (CUSA26625) plays co-op with PCs and Switches, host or guest.
// Fakes the PSN room layer of scePlayStation4.prx (the game's C# calls these exports by name; no hook
// calls an original) and carries the game's own messages:
//   - to a Switch directly: sw.c speaks ldn_mitm + Pia (the PC bridge's protocol, ported), no PC needed;
//   - to a PC over TCP port 24645 (sv_join.py on the PC, found by a UDP probe, see read_config).
// PC link frames both ways: int32 LE length + bytes; frames starting 0xFF are control.
//   join mode (Co-op > Join): data frames are the host's messages as they are.
//   host mode (Co-op > Host): data frames carry a 1-byte guest slot first; the PC announces guests
//   with 0xFF"GUEST+"<slot><name> / 0xFF"GUEST-"<slot>.
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <orbis/libkernel.h>
#include <orbis/Net.h>
#include <orbis/UserService.h>
#include "plugin_common.h"
#include "Detour.h"
#include "sw.h"

attr_public const char *g_pluginName = "svbridge";
attr_public const char *g_pluginDesc = "Stardew Crossplay — PC Switch PS4 — by Stef-ZT";
attr_public const char *g_pluginAuth = "Stef-ZT";
attr_public uint32_t g_pluginVersion = 0x00000200;   // release 2

#define PC_PORT 24645
#define ROOM_ID 0x5344ULL
#define HOST_ACCOUNT 0x5043484f5354ULL     // "PCHOST": the remote host in join mode
#define GUEST_ACCOUNT 0x4755455354000000ULL // "GUEST" + slot: guests in host mode
#define MAX_GUESTS 8
#define SW_SLOT (MAX_GUESTS - 1)            // host mode: the Switch guest (the PC hub uses 0..)
#define ROOM_SW 0x5357ULL                    // a Switch farm in the search list

// ------------------------------------------------------------------ log
static int g_log = -1;
static OrbisPthreadMutex g_loglock;
void svlog(const char *fmt, ...) {
    char buf[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 1) n = sizeof buf - 1;
    scePthreadMutexLock(&g_loglock);
    if (g_log >= 0) sceKernelWrite(g_log, buf, n);
    scePthreadMutexUnlock(&g_loglock);
}

#define TRACE() do { static int _n; if (_n < 3) { _n++; svlog("> %s\n", __func__); } } while (0)

// ------------------------------------------------------------------ fake objects (opaque to the C# side)
typedef struct { uint64_t account; uint16_t id; char name[17]; volatile int active; } Member;
static Member M_host, M_me, M_guest[MAX_GUESTS];   // C# gets &M_x as the CSRoomMember instance
static volatile int g_pi_sock[MAX_GUESTS];          // host mode: a Stardew Pi guest's connection, or -1
static uint8_t o_info[64], o_info_sw[64], o_room[64];
static void *(*game_malloc)(size_t);   // libc.prx malloc: the C# side FreeHGlobal()s the search list
static volatile int g_hosting;         // Create .. Leave
static volatile int g_in_room;         // Join .. Leave
static volatile int g_sw_room;         // the joined room is a Switch farm
static uint64_t g_join_room;           // CSJoinRoomRequest::SetRoomId
static SwFarm S_farm; static int S_have;   // a Switch farm found by Search

// lobby of the PC farm (join mode, from lobby.txt: host name, then key/value lines)
static char L_host[64] = "PC", L_farmName[128], L_farmhands[256];
static int L_farmType, L_date = 1, L_newFarmhands = 1, L_have;
// lobby of our own farm (host mode, captured from the game's room attributes)
static char H_farmName[128], H_farmhands[256];
static int H_farmType = -1, H_date, H_newFarmhands;

static Member *owner(void) { return g_hosting ? &M_me : &M_host; }

static int members(Member **out) {   // owner first, like a PSN room
    int n = 0;
    out[n++] = owner();
    if (g_hosting) {
        for (int i = 0; i < MAX_GUESTS; i++) if (M_guest[i].active) out[n++] = &M_guest[i];
    } else out[n++] = &M_me;
    return n;
}

// ------------------------------------------------------------------ session events
typedef struct { uint8_t kind; uint8_t pad[7]; uint64_t account; char online_id[17]; uint8_t pad2[3]; int32_t result, data; uint32_t pad3; } SessionEvent;
_Static_assert(sizeof(SessionEvent) == 48, "SessionEvent layout (C# Internal, Size = 48)");
enum { EV_JOINED = 3, EV_LEFT = 5, EV_ROOM_DESTROYED = 7 };
static SessionEvent g_ev[64];
static int ev_head, ev_tail;
static OrbisPthreadMutex g_evlock;

static void push_event(int kind, const Member *m) {
    scePthreadMutexLock(&g_evlock);
    if ((ev_tail + 1) % 64 != ev_head) {
        SessionEvent *e = &g_ev[ev_tail];
        memset(e, 0, sizeof *e);
        e->kind = kind; e->account = m->account;
        snprintf(e->online_id, sizeof e->online_id, "%s", m->name);
        ev_tail = (ev_tail + 1) % 64;
    }
    scePthreadMutexUnlock(&g_evlock);
}

static void drop_guests(void) {   // host mode: the PC link is gone, so are its guests (not the Switch's)
    for (int i = 0; i < SW_SLOT; i++)
        if (M_guest[i].active && g_pi_sock[i] < 0) { M_guest[i].active = 0; push_event(EV_LEFT, &M_guest[i]); }
}

// ------------------------------------------------------------------ TCP link to the PC
static char g_pc_ip[32];
static int g_sock = -1;
static volatile int g_lost = 1;
static OrbisPthreadMutex g_qlock, g_slock, g_linklock;
typedef struct Frame { struct Frame *next; uint32_t n; uint8_t d[]; } Frame;
static Frame *q_head, *q_tail;

typedef struct { uint8_t len, family; uint16_t port; uint32_t addr; uint8_t zero[8]; } SockIn;

static int send_frame2(const void *a, uint32_t na, const void *b, uint32_t nb) {   // one frame from two parts
    if (g_sock < 0 || g_lost) return 0;
    uint32_t n = na + nb;
    const void *part[2] = {a, b}; uint32_t len[2] = {na, nb};
    scePthreadMutexLock(&g_slock);
    int ok = sceNetSend(g_sock, &n, 4, 0) == 4;
    for (int p = 0; p < 2; p++)
        for (uint32_t off = 0; ok && off < len[p];) {
            int r = sceNetSend(g_sock, (const uint8_t *)part[p] + off, len[p] - off, 0);
            if (r <= 0) ok = 0; else off += r;
        }
    scePthreadMutexUnlock(&g_slock);
    if (!ok) { g_lost = 1; svlog("send failed\n"); }
    return ok;
}
static int send_frame(const void *d, uint32_t n) { return send_frame2(d, n, 0, 0); }

static int recv_all(int s, void *d, uint32_t n) {
    for (uint32_t off = 0; off < n;) {
        int r = sceNetRecv(s, (uint8_t *)d + off, n - off, 0);
        if (r <= 0) return 0;
        off += r;
    }
    return 1;
}

static char *next_line(char **p) {   // splits on '\n' keeping empty lines (lobby values can be empty)
    if (!*p) return 0;
    char *l = *p, *e = strchr(l, '\n');
    if (e) { *e = 0; *p = e + 1; } else *p = 0;
    return l;
}

static void parse_lobby(char *t) {   // "host\nkey\nvalue\n..."
    char *p = t, *line = next_line(&p), *k;
    if (!line) return;
    snprintf(L_host, sizeof L_host, "%s", line);
    L_farmName[0] = L_farmhands[0] = 0;
    while ((k = next_line(&p))) {
        char *v = next_line(&p);
        if (!v) v = "";
        if (!strcmp(k, "farmName")) snprintf(L_farmName, sizeof L_farmName, "%s", v);
        else if (!strcmp(k, "farmhands")) snprintf(L_farmhands, sizeof L_farmhands, "%s", v);
        else if (!strcmp(k, "farmType")) L_farmType = atoi(v);
        else if (!strcmp(k, "date")) L_date = atoi(v);
        else if (!strcmp(k, "newFarmhands")) L_newFarmhands = !strcmp(v, "True");
    }
    snprintf(M_host.name, sizeof M_host.name, "%s", L_host);
    L_have = L_farmName[0] != 0;
    svlog("lobby: host=%s farm=%s type=%d date=%d new=%d\n", L_host, L_farmName, L_farmType, L_date, L_newFarmhands);
}

const char *user_name(void) {   // the signed-in PS4 user: owner in farm lists, our name on Switch farms
    static char name[32];
    int32_t uid;
    if (!name[0] && (sceUserServiceGetInitialUser(&uid) != 0 || sceUserServiceGetUserName(uid, name, 17) != 0 || !name[0]))
        snprintf(name, sizeof name, "PS4");
    return name;
}
// "<first>\nfarmName\n<v>\n..." of our farm. The PC hub gets first = "PS4" (its marker) and the name
// as ownerName; the Switch's list shows first, so it gets the name.
static int host_lobby(char *t, int cap, const char *first) {
    int n = snprintf(t, cap, "%s\nfarmName\n%s\nfarmType\n%d\ndate\n%d\nfarmhands\n%s\nnewFarmhands\n%s\nownerName\n%s",
                     first, H_farmName, H_farmType, H_date, H_farmhands, H_newFarmhands ? "True" : "False", user_name());
    return n < cap ? n : cap - 1;
}
int sw_lobby(char *out, int cap) {
    char owner[48];
    snprintf(owner, sizeof owner, "[PS4] %s", user_name());   // as the Switch's farm list shows it
    return g_hosting && H_farmName[0] ? host_lobby(out, cap, owner) : 0;
}

static void send_host_lobby(void) {   // host mode: the PC writes it to lobby.txt (the PC's farm list)
    char t[600] = "\xffLOBBYDATA\n";
    send_frame(t, 11 + host_lobby(t + 11, sizeof t - 11, "PS4"));
}

static void on_control(uint8_t *d, uint32_t n) {
    if (n >= 7 && !memcmp(d, "\xffLOBBY\n", 7)) { d[n] = 0; parse_lobby((char *)d + 7); return; }
    if (n >= 8 && !memcmp(d, "\xffGUEST+", 7) && d[7] < SW_SLOT && g_hosting) {
        Member *m = &M_guest[d[7]];
        d[n] = 0;
        snprintf(m->name, sizeof m->name, "%s", (char *)d + 8);
        m->active = 1;
        svlog("guest %d (%s) arrived\n", d[7], m->name);
        push_event(EV_JOINED, m);
        return;
    }
    if (n >= 8 && !memcmp(d, "\xffGUEST-", 7) && d[7] < SW_SLOT) {
        Member *m = &M_guest[d[7]];
        svlog("guest %d (%s) left\n", d[7], m->name);
        if (m->active) { m->active = 0; push_event(EV_LEFT, m); }
        return;
    }
    svlog("unknown control frame (%u bytes)\n", n);
}

static void *reader(void *arg) {
    int s = (int)(intptr_t)arg;
    uint32_t n;
    while (recv_all(s, &n, 4)) {
        if (n > 16 * 1024 * 1024) break;
        Frame *f = malloc(sizeof(Frame) + n + 1);
        if (!f || !recv_all(s, f->d, n)) { free(f); break; }
        f->n = n; f->next = 0; f->d[n] = 0;
        if (n && f->d[0] == 0xff) { on_control(f->d, n); free(f); continue; }
        scePthreadMutexLock(&g_qlock);
        if (q_tail) q_tail->next = f; else q_head = f;
        q_tail = f;
        scePthreadMutexUnlock(&g_qlock);
    }
    if (s == g_sock) {   // not a link we already replaced
        svlog("connection to the PC closed\n");
        g_lost = 1;
        if (g_hosting) drop_guests();
        else if (g_in_room && !g_sw_room) { g_in_room = 0; push_event(EV_ROOM_DESTROYED, &M_host); }   // a Switch host is not the PC
    }
    return 0;
}

static void clear_queue(void) {
    scePthreadMutexLock(&g_qlock);
    while (q_head) { Frame *f = q_head; q_head = f->next; free(f); }
    q_tail = 0;
    scePthreadMutexUnlock(&g_qlock);
}

static void enqueue(uint8_t slot, const uint8_t *d, uint32_t n) {   // slot 0xff: none (join mode)
    int pre = slot != 0xff;
    Frame *f = malloc(sizeof(Frame) + n + 2);
    if (!f) return;
    if (pre) f->d[0] = slot;
    memcpy(f->d + pre, d, n);
    f->n = n + pre; f->next = 0;
    scePthreadMutexLock(&g_qlock);
    if (q_tail) q_tail->next = f; else q_head = f;
    q_tail = f;
    scePthreadMutexUnlock(&g_qlock);
}

// ------------------------------------------------------------------ sw.c callbacks (its worker thread)
void sw_deliver(const uint8_t *msg, int n) { enqueue(g_hosting ? SW_SLOT : 0xff, msg, n); }
void sw_guest(int arrived, const char *name) {
    Member *m = &M_guest[SW_SLOT];
    if (arrived && g_hosting && !m->active) {
        snprintf(m->name, sizeof m->name, "%.16s", name && name[0] ? name : "Switch");
        m->active = 1;
        push_event(EV_JOINED, m);
    } else if (!arrived && m->active) {
        m->active = 0;
        push_event(EV_LEFT, m);
    }
}
void sw_lost(void) {   // never sw_stop() here: this runs on sw.c's own thread
    if (g_in_room && g_sw_room) { g_in_room = 0; push_event(EV_ROOM_DESTROYED, &M_host); }
}

// ------------------------------------------------------------------ Stardew Pi guests (host mode)
// The Pi connects like to the PC bridge's guest port: 0xFF'PI <name>', 0xFF'JOIN', then game frames
// (int32 LE length + bytes) both ways, one connection per Switch it carries.
#define PI_FIRST 4   // Pi guests take slots 6..4: the PC hub numbers its guests from 0, SW_SLOT is the modded Switch
// shortcut: a PC hub with more than 4 guests would share slots with Pi guests; split the range if that ever happens
static int pi_send(int s, const uint8_t *d, uint32_t n) {   // only the game thread sends to a Pi guest
    if (sceNetSend(s, &n, 4, 0) != 4) return 0;
    for (uint32_t off = 0; off < n;) {
        int r = sceNetSend(s, d + off, n - off, 0);
        if (r <= 0) return 0;
        off += r;
    }
    return 1;
}

static void *pi_guest(void *arg) {
    int s = (int)(intptr_t)arg, slot = -1;
    char name[17] = "Switch";
    uint32_t n;
    while (recv_all(s, &n, 4) && n <= 16 * 1024 * 1024) {
        uint8_t *d = malloc(n + 1);
        if (!d || !recv_all(s, d, n)) { free(d); break; }
        d[n] = 0;
        if (n > 4 && !memcmp(d, "\xffPI ", 4)) snprintf(name, sizeof name, "%.16s", (char *)d + 4);
        else if (n == 5 && !memcmp(d, "\xffJOIN", 5) && slot < 0) {
            scePthreadMutexLock(&g_linklock);
            for (int i = SW_SLOT - 1; i >= PI_FIRST && slot < 0; i--)
                if (!M_guest[i].active && g_pi_sock[i] < 0) slot = i;
            if (slot >= 0 && g_hosting) {
                g_pi_sock[slot] = s;
                snprintf(M_guest[slot].name, sizeof M_guest[slot].name, "%s", name);
                M_guest[slot].active = 1;
            } else slot = -1;
            scePthreadMutexUnlock(&g_linklock);
            if (slot < 0) { svlog("Pi guest %s: no free slot\n", name); free(d); break; }
            svlog("Pi guest %d (%s) arrived\n", slot, name);
            push_event(EV_JOINED, &M_guest[slot]);
        } else if (slot >= 0 && d[0] != 0xff) enqueue((uint8_t)slot, d, n);
        free(d);
    }
    if (slot >= 0) {
        g_pi_sock[slot] = -1;
        svlog("Pi guest %d (%s) left\n", slot, name);
        if (M_guest[slot].active) { M_guest[slot].active = 0; push_event(EV_LEFT, &M_guest[slot]); }
    }
    sceNetSocketClose(s);
    return 0;
}

static void *pi_listen(void *arg) {
    int l = sceNetSocket("svbridge_pil", ORBIS_NET_AF_INET, ORBIS_NET_SOCK_STREAM, 0), one = 1;
    sceNetSetsockopt(l, 0xffff, 0x0004 /* SO_REUSEADDR */, &one, sizeof one);
    SockIn a; memset(&a, 0, sizeof a);
    a.len = sizeof a; a.family = ORBIS_NET_AF_INET; a.port = sceNetHtons(PC_PORT);
    if (l < 0 || sceNetBind(l, (OrbisNetSockaddr *)&a, sizeof a) < 0 || sceNetListen(l, 4) < 0) {
        svlog("Pi guest port %d: listen failed\n", PC_PORT);
        return 0;
    }
    for (;;) {
        SockIn from; OrbisNetSocklen_t fl = sizeof from;
        int s = sceNetAccept(l, (OrbisNetSockaddr *)&from, &fl);
        if (s < 0) { sceKernelUsleep(100000); continue; }
        if (!g_hosting) { sceNetSocketClose(s); continue; }   // the Pi retries in 2 s
        sceNetSetsockopt(s, 6 /* IPPROTO_TCP */, 1 /* TCP_NODELAY */, &one, sizeof one);
        OrbisPthread th;
        scePthreadCreate(&th, NULL, pi_guest, (void *)(intptr_t)s, "svbridge_pi");
    }
}

static void close_link(void) {
    scePthreadMutexLock(&g_linklock);
    g_lost = 1;
    int s = g_sock; g_sock = -1;
    if (s >= 0) sceNetSocketClose(s);
    scePthreadMutexUnlock(&g_linklock);
}

static void save_config(void);
static int ensure_link(int quiet, int sweep) {
    if (!g_lost) return 1;
    // find the PC bridge first (UDP, fast): a TCP connect to an address nobody answers takes 75 s
    char ip[32];
    snprintf(ip, sizeof ip, "%s", g_pc_ip);
    if (!sw_find_pc(ip, sizeof ip, sweep)) return 0;
    if (strcmp(ip, g_pc_ip)) { snprintf(g_pc_ip, sizeof g_pc_ip, "%s", ip); svlog("found the PC at %s\n", ip); save_config(); }
    // connect without holding the lock: an unreachable PC takes 75 s, and nobody else may wait on that
    int s = sceNetSocket("svbridge", ORBIS_NET_AF_INET, ORBIS_NET_SOCK_STREAM, 0);
    if (s < 0) { svlog("socket failed %x\n", s); return 0; }
    SockIn a; memset(&a, 0, sizeof a);
    a.len = sizeof a; a.family = ORBIS_NET_AF_INET; a.port = sceNetHtons(PC_PORT);
    sceNetInetPton(ORBIS_NET_AF_INET, g_pc_ip, &a.addr);
    int r = sceNetConnect(s, (OrbisNetSockaddr *)&a, sizeof a);
    if (r < 0) {
        if (!quiet) svlog("connect %s:%d failed %x\n", g_pc_ip, PC_PORT, r);
        sceNetSocketClose(s);
        return !g_lost;   // another attempt may have succeeded meanwhile
    }
    scePthreadMutexLock(&g_linklock);
    if (!g_lost) {   // someone else connected first: keep theirs
        scePthreadMutexUnlock(&g_linklock);
        sceNetSocketClose(s);
        return 1;
    }
    if (g_sock >= 0) sceNetSocketClose(g_sock);
    int one = 1;
    sceNetSetsockopt(s, 6 /* IPPROTO_TCP */, 1 /* TCP_NODELAY */, &one, sizeof one);
    g_sock = s; g_lost = 0;
    svlog("connected to the PC %s:%d\n", g_pc_ip, PC_PORT);
    OrbisPthread th;
    scePthreadCreate(&th, NULL, reader, (void *)(intptr_t)s, "svbridge_rx");
    scePthreadMutexUnlock(&g_linklock);
    return 1;
}

// host mode: keep (re)connecting to the PC while the farm is open, so the PC can start its bridge any time
static void *host_link(void *arg) {
    for (int i = 0; g_hosting; i++) {
        // the known PC every 2 s, the whole network every 10 s
        if (g_lost && ensure_link(1, i % 5 == 0)) { send_frame("\xffHOST", 5); send_host_lobby(); }
        if (sw_peers_dirty()) save_config();
        sceKernelUsleep(2000000);
    }
    return 0;
}

// ------------------------------------------------------------------ hooks
// bool returns: the C# imports have no MarshalAs, so Mono reads a 4-byte BOOL; return int 0/1.
// No hook calls the original: GoldHEN's trampoline copy of one crashed (relative operand in its first bytes).
static int h_CheckNpAvailability(int user) { TRACE(); return 0; }
static int h_CheckPlus(int user, int feature, uint8_t *ok) { TRACE(); if (ok) *ok = 1; return 0; }
static int h_GetParentalControlInfo(int user, int8_t *age, uint8_t *c, uint8_t *ch, uint8_t *u) {
    TRACE();
    if (age) *age = 30;
    if (c) *c = 0;
    if (ch) *ch = 0;
    if (u) *u = 0;
    return 0;
}
static int h_NotifyPlusFeature(int user, int feature) { return 0; }
static int h_GetAccountIdByUserId(int user, uint64_t *out) { TRACE(); if (out) *out = M_me.account; return 0; }
static int h_GetOnlineIdByUserId(int user, char *out) { TRACE(); if (out) snprintf(out, 16, "PS4"); return 0; }   // C# buffer: 16
static int h_MatchingInitialize(int user, void *cfg) { TRACE(); return 0; }
static volatile int g_connecting;
static void *connect_bg(void *arg) {
    if (__sync_lock_test_and_set(&g_connecting, 1)) return 0;   // one attempt at a time
    ensure_link(0, 1);
    __sync_lock_release(&g_connecting);
    return 0;
}
static int h_MatchingSearch(void *req, void *resp) {
    TRACE();
    L_have = 0;
    // connect in the background: an unreachable PC took 75 s here and blocked hosting queued behind it
    if (g_lost) { OrbisPthread th; scePthreadCreate(&th, NULL, connect_bg, NULL, "svbridge_conn"); }
    for (int i = 0; i < 30 && g_lost && (g_connecting || i < 2); i++) sceKernelUsleep(100000);   // until the attempt ends
    if (!g_lost) {
        send_frame("\xffLOBBY", 6);
        for (int i = 0; i < 30 && !L_have && !g_lost; i++) sceKernelUsleep(100000);
    }
    S_have = sw_scan(&S_farm, 1, g_pc_ip) > 0;   // shortcut: lists the first Switch farm only
    if (sw_peers_dirty()) save_config();
    svlog("Matching.Search -> %d farm(s)\n", L_have + S_have);
    return 0;
}
static void h_JoinSetRoomId(void *self, uint64_t id) { g_join_room = id; }
static int h_MatchingJoin(void *req, void *resp) {
    TRACE();
    if (g_join_room == ROOM_SW && S_have) {
        clear_queue();
        g_hosting = 0;
        M_me.id = 2;
        snprintf(M_host.name, sizeof M_host.name, "%s", S_farm.host[0] ? S_farm.host : "Switch");
        if (!sw_join(&S_farm)) return 0x80550c3a;
        g_sw_room = 1;
        g_in_room = 1;
        svlog("Matching.Join -> joined the Switch farm\n");
        return 0;
    }
    g_sw_room = 0;
    if (g_lost) return 0x80550c3a;   // the link Search opened is gone: the game shows a join error
    clear_queue();
    g_hosting = 0;
    M_me.id = 2;   // the host is member 1
    send_frame("\xffJOIN", 5);
    g_in_room = 1;
    svlog("Matching.Join -> joined the PC farm\n");
    return 0;
}
static int h_MatchingCreate(void *req, void *resp) {
    TRACE();
    close_link();
    clear_queue();
    for (int i = 0; i < MAX_GUESTS; i++) M_guest[i].active = 0;
    M_me.id = 1;   // we own the room; guests are 2..
    g_hosting = 1;
    OrbisPthread th;
    scePthreadCreate(&th, NULL, host_link, NULL, "svbridge_host");
    sw_host_start();
    svlog("Matching.Create -> hosting; waiting for Switches and the PC bridge\n");
    return 0;
}
static void *g_mod_resp[2];   // the Modify responses we "completed"
static int h_ModifyExternal(void *req, void *resp) { TRACE(); g_mod_resp[0] = resp; send_host_lobby(); return 0; }
static int h_ModifyInternal(void *req, void *resp) { TRACE(); g_mod_resp[1] = resp; return 0; }
static int h_MatchingInvite(void *req, void *resp) { TRACE(); return 0; }
static uint8_t (*resp_busy)(void *);   // what CSResponse::GetDone negates (read from its call before hooking)
static int h_ResponseGetDone(void *self) {
    if (self && (self == g_mod_resp[0] || self == g_mod_resp[1])) return 1;
    return resp_busy ? !resp_busy(*(void **)((uint8_t *)self + 8)) : 1;
}
static int h_SetExtAttrStr(void *self, const char *name, const char *v) {
    if (!strcmp(name, "farmName")) snprintf(H_farmName, sizeof H_farmName, "%.128s", v);
    else if (!strcmp(name, "farmhands")) snprintf(H_farmhands, sizeof H_farmhands, "%.128s", v);
    return 0;
}
static int h_SetExtAttrInt(void *self, const char *name, uint32_t v) {
    if (!strcmp(name, "farmType")) H_farmType = -1 - (int)v;   // stored as -1 - farmType
    else if (!strcmp(name, "date")) H_date = (int)v;
    else if (!strcmp(name, "newFarmhands")) H_newFarmhands = v != 0;
    return 0;
}
// Room requests: the real constructors use PSN toolkit state that offline never initialized (crash:
// CSCreateRoomRequest ctor -> prx+0x21cde read of 0x10). Ours point the request's inner pointers at a
// dummy block, so the game's real CSRequest setters (IsAsync, UserId) land somewhere harmless; every
// room-specific setter and destructor does nothing. Our Create/Modify never read the requests.
static uint8_t g_dummy_req[16384];
static void h_ReqCtor(void *self) { TRACE(); ((void **)self)[0] = 0; ((void **)self)[1] = g_dummy_req; ((void **)self)[2] = g_dummy_req; }
static int h_Nop(void) { return 0; }
static void *h_SearchGetResult(void *self) {
    TRACE();
    void *l = game_malloc ? game_malloc(64) : malloc(64);
    if (l) memset(l, 0, 64);
    return l;
}
static void *h_JoinGetResult(void *self) { TRACE(); return o_room; }
static void *h_CreateGetResult(void *self) { TRACE(); return o_room; }
static uint32_t h_ListGetCount(void *self) { TRACE(); return L_have + S_have; }
static void *h_ListTryGet(void *self, int i) {
    TRACE();
    if (L_have && i == 0) return o_info;
    if (S_have && i == L_have) return o_info_sw;
    return 0;
}
static void h_ListDtor(void *self) {}
static uint64_t h_InfoGetRoomId(void *self) { return self == o_info_sw ? ROOM_SW : ROOM_ID; }
static const char *h_InfoGetName(void *self) {
    static char sw[80];
    if (g_hosting) return user_name();
    if (self != o_info_sw) return L_host;
    snprintf(sw, sizeof sw, "[NSW] %s", S_farm.host);   // a Switch farm in the PS4's list
    return sw;
}
static void *h_InfoFindOwner(void *self) { return owner(); }
static void *h_InfoFindMyself(void *self) { return &M_me; }
static void *h_InfoGetMember(void *self, int i) {
    Member *m[MAX_GUESTS + 2]; int n = members(m);
    return i >= 0 && i < n ? m[i] : 0;
}
static int h_InfoGetNumMembers(void *self) { Member *m[MAX_GUESTS + 2]; return members(m); }
static int h_InfoGetAttrStr(void *self, const char *name, char *out) {
    int sw = self == o_info_sw;
    const char *v = !strcmp(name, "farmName") ? (sw ? S_farm.farmName : L_farmName)
                  : !strcmp(name, "farmhands") ? (sw ? S_farm.farmhands : L_farmhands) : 0;
    if (!v || !out) return 0;
    snprintf(out, 256, "%s", v);   // the C# buffer is sbyte[256]
    return 1;
}
static int h_InfoGetAttrInt(void *self, const char *name, int *out) {
    if (!out) return 0;
    int sw = self == o_info_sw;
    if (!strcmp(name, "farmType")) *out = -1 - (sw ? S_farm.farmType : L_farmType);   // the PS4 host stores -1 - farmType
    else if (!strcmp(name, "date")) *out = sw ? S_farm.date : L_date;
    else if (!strcmp(name, "newFarmhands")) *out = sw ? S_farm.newFarmhands : L_newFarmhands;
    else if (!strcmp(name, "protocolVersion")) *out = 1615;  // "1.6.15" in Ps4SDKNetHelper._versions
    else return 0;
    return 1;
}
static uint64_t h_MemberGetAccountId(Member *self) { return self->account; }
static const char *h_MemberGetOnlineId(Member *self) { return self->name; }
static uint16_t h_MemberGetRoomMemberId(Member *self) { return self->id; }
static void *h_RoomGetInfo(void *self) { return !g_hosting && g_sw_room ? o_info_sw : o_info; }
static void *h_RoomGetMyself(void *self) { return &M_me; }
static void *h_RoomGetOwner(void *self) { return owner(); }
static void h_RoomUpdate(void *self) {}
static int h_RoomTryGetEvent(void *self, SessionEvent *ev) {
    int got = 0;
    scePthreadMutexLock(&g_evlock);
    if (ev && ev_head != ev_tail) { *ev = g_ev[ev_head]; ev_head = (ev_head + 1) % 64; got = 1; }
    scePthreadMutexUnlock(&g_evlock);
    if (got) svlog("event %d for %s\n", ev->kind, ev->online_id);
    return got;
}
static int h_RoomGetIsHost(void *self) { return g_hosting; }
static void h_RoomDumpState(void *self) {}

typedef struct { uint16_t from, to; int8_t t0, t1, t2, t3; uint32_t size; } PacketHeader;
static int h_RoomSendData(void *self, const PacketHeader *h, uint8_t *payload, int reliable) {
    if (!g_hosting) return g_sw_room ? sw_send(payload, h->size) : send_frame(payload, h->size);
    for (int i = 0; i < MAX_GUESTS; i++)
        if (M_guest[i].active && M_guest[i].id == h->to) {
            if (i == SW_SLOT) return sw_send(payload, h->size);
            int ps = g_pi_sock[i];
            if (ps >= 0) return pi_send(ps, payload, h->size);
            uint8_t slot = i; return send_frame2(&slot, 1, payload, h->size);
        }
    return 0;
}
static int h_RoomTryReceiveData(void *self, uint8_t *(*getbuf)(int), PacketHeader *h, uint8_t **out) {
    for (;;) {
        scePthreadMutexLock(&g_qlock);
        Frame *f = q_head;
        if (f) { q_head = f->next; if (!q_head) q_tail = 0; }
        scePthreadMutexUnlock(&g_qlock);
        if (!f) return 0;
        const uint8_t *d = f->d; uint32_t n = f->n;
        if (g_hosting) {
            if (n < 1 || d[0] >= MAX_GUESTS || !M_guest[d[0]].active) { free(f); continue; }   // from a guest that left
            h->from = M_guest[d[0]].id; h->to = M_me.id; d++; n--;
        } else {
            h->from = M_host.id; h->to = M_me.id;
        }
        h->t0 = 42; h->t1 = h->t2 = h->t3 = 0; h->size = n;
        uint8_t *b = getbuf((int)n);
        memcpy(b, d, n);
        *out = b;
        free(f);
        return 1;
    }
}
static int h_RoomsLeave(void) {
    TRACE();
    svlog("Rooms.Leave\n");
    g_in_room = 0;
    int was_hosting = g_hosting;
    g_hosting = 0;
    sw_stop();
    g_sw_room = 0;
    close_link();
    clear_queue();
    if (was_hosting) for (int i = 0; i < MAX_GUESTS; i++) {
        M_guest[i].active = 0;
        int ps = g_pi_sock[i];
        if (ps >= 0) sceNetShutdown(ps, 2);   // its reader closes it: the Pi sees the farm end
    }
    scePthreadMutexLock(&g_evlock); ev_head = ev_tail = 0; scePthreadMutexUnlock(&g_evlock);
    return 0;
}

#define GETDONE "_ZN7Network7Toolkit10CSResponse7GetDoneEv"
static const struct { const char *sym; void *hook; } HOOKS[] = {
    {"_ZN7Network2Np19CheckNpAvailabilityEi", h_CheckNpAvailability},
    {"_ZN7Network2Np9CheckPlusEiNS_13NpPlusFeatureEPb", h_CheckPlus},
    {"_ZN7Network2Np22GetParentalControlInfoEiPaPbS2_S2_", h_GetParentalControlInfo},
    {"_ZN7Network2Np17NotifyPlusFeatureEiNS_13NpPlusFeatureE", h_NotifyPlusFeature},
    {"_ZN7Network2Np20GetAccountIdByUserIdEiRm", h_GetAccountIdByUserId},
    {"_ZN7Network2Np19GetOnlineIdByUserIdEiPc", h_GetOnlineIdByUserId},
    {"_ZN7Network7Toolkit8Matching10InitializeEiRKNS0_15AttributeConfigE", h_MatchingInitialize},
    {"_ZN7Network7Toolkit8Matching6SearchEPNS0_20CSSearchRoomsRequestEPNS0_21CSSearchRoomsResponseE", h_MatchingSearch},
    {"_ZN7Network7Toolkit8Matching4JoinEPNS0_17CSJoinRoomRequestEPNS0_18CSJoinRoomResponseE", h_MatchingJoin},
    {"_ZN7Network7Toolkit17CSJoinRoomRequest9SetRoomIdEm", h_JoinSetRoomId},
    {"_ZN7Network7Toolkit8Matching6CreateEPNS0_19CSCreateRoomRequestEPNS0_20CSCreateRoomResponseE", h_MatchingCreate},
    {"_ZN7Network7Toolkit8Matching6ModifyEPNS0_31CSModifyRoomExternalInfoRequestEPNS0_20CSModifyRoomResponseE", h_ModifyExternal},
    {"_ZN7Network7Toolkit8Matching6ModifyEPNS0_31CSModifyRoomInternalInfoRequestEPNS0_20CSModifyRoomResponseE", h_ModifyInternal},
    {"_ZN7Network7Toolkit8Matching6InviteEPNS0_19CSSendInviteRequestEPNS0_20CSSendInviteResponseE", h_MatchingInvite},
    {GETDONE, h_ResponseGetDone},
    {"_ZN7Network7Toolkit19CSCreateRoomRequestC2Ev", h_ReqCtor},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequestC2Emii", h_ReqCtor},
    {"_ZN7Network7Toolkit31CSModifyRoomInternalInfoRequestC2Emi", h_ReqCtor},
    {"_ZN7Network7Toolkit19CSCreateRoomRequestD2Ev", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest11SetPasswordEPKc", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest11SetTopologyENS0_12TopologyTypeE", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest12SetAttributeEPKcPc", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest12SetAttributeEPKcj", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest13SetVisibilityENS0_14RoomVisibilityE", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest16SetMaxNumMembersEi", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest17SetSystemJoinableEb", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest18SetDisplayOnSystemEb", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest19SetNumReservedSlotsEs", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest21SetOwnershipMigrationEb", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest7SetNameEPKc", h_Nop},
    {"_ZN7Network7Toolkit19CSCreateRoomRequest9SetStatusEPKc", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequestD2Ev", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequest11SetRoomNameEPKc", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequest18SetSearchAttributeEPKcPc", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequest18SetSearchAttributeEPKcj", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomInternalInfoRequestD2Ev", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomInternalInfoRequest12SetAttributeEPKcPc", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomInternalInfoRequest12SetAttributeEPKci", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomInternalInfoRequest13SetVisibilityENS0_14RoomVisibilityE", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomInternalInfoRequest9SetClosedENS0_15OptionalBooleanE", h_Nop},
    {"_ZN7Network7Toolkit19CSModifyRoomRequest9SetUserIdEi", h_Nop},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequest20SetExternalAttributeEPKcPc", h_SetExtAttrStr},
    {"_ZN7Network7Toolkit31CSModifyRoomExternalInfoRequest20SetExternalAttributeEPKcj", h_SetExtAttrInt},
    {"_ZN7Network7Toolkit21CSSearchRoomsResponse9GetResultEv", h_SearchGetResult},
    {"_ZN7Network7Toolkit18CSJoinRoomResponse9GetResultEv", h_JoinGetResult},
    {"_ZN7Network7Toolkit20CSCreateRoomResponse9GetResultEv", h_CreateGetResult},
    {"_ZNK7Network7Toolkit21CSRoomInformationList8GetCountEv", h_ListGetCount},
    {"_ZNK7Network7Toolkit21CSRoomInformationList6TryGetEi", h_ListTryGet},
    {"_ZN7Network7Toolkit21CSRoomInformationListD2Ev", h_ListDtor},
    {"_ZNK7Network7Toolkit17CSRoomInformation9GetRoomIdEv", h_InfoGetRoomId},
    {"_ZNK7Network7Toolkit17CSRoomInformation7GetNameEv", h_InfoGetName},
    {"_ZNK7Network7Toolkit17CSRoomInformation9FindOwnerEv", h_InfoFindOwner},
    {"_ZNK7Network7Toolkit17CSRoomInformation10FindMyselfEv", h_InfoFindMyself},
    {"_ZNK7Network7Toolkit17CSRoomInformation9GetMemberEi", h_InfoGetMember},
    {"_ZNK7Network7Toolkit17CSRoomInformation13GetNumMembersEv", h_InfoGetNumMembers},
    {"_ZN7Network7Toolkit17CSRoomInformation12GetAttributeEPKcPc", h_InfoGetAttrStr},
    {"_ZN7Network7Toolkit17CSRoomInformation12GetAttributeEPKcPi", h_InfoGetAttrInt},
    {"_ZNK7Network7Toolkit12CSRoomMember12GetAccountIdEv", h_MemberGetAccountId},
    {"_ZNK7Network7Toolkit12CSRoomMember11GetOnlineIdEv", h_MemberGetOnlineId},
    {"_ZNK7Network7Toolkit12CSRoomMember15GetRoomMemberIdEv", h_MemberGetRoomMemberId},
    {"_ZNK7Network7Toolkit6CSRoom7GetInfoEv", h_RoomGetInfo},
    {"_ZNK7Network7Toolkit6CSRoom9GetMyselfEv", h_RoomGetMyself},
    {"_ZNK7Network7Toolkit6CSRoom8GetOwnerEv", h_RoomGetOwner},
    {"_ZN7Network7Toolkit6CSRoom6UpdateEv", h_RoomUpdate},
    {"_ZN7Network7Toolkit6CSRoom11TryGetEventEPNS0_12SessionEventE", h_RoomTryGetEvent},
    {"_ZN7Network7Toolkit6CSRoom8SendDataEPKNS0_14CSPacketHeaderEPhb", h_RoomSendData},
    {"_ZN7Network7Toolkit6CSRoom14TryReceiveDataEPFPhiEPNS0_14CSPacketHeaderEPS2_", h_RoomTryReceiveData},
    {"_ZNK7Network7Toolkit6CSRoom9GetIsHostEv", h_RoomGetIsHost},
    {"_ZNK7Network7Toolkit6CSRoom9DumpStateEv", h_RoomDumpState},
    {"_ZN7Network7Toolkit5Rooms5LeaveEv", h_RoomsLeave},
};

// ------------------------------------------------------------------ startup
static int find_module(const char *name) {
    OrbisKernelModule mods[256]; size_t n = 0;
    if (sceKernelGetModuleList(mods, 256, &n) != 0) return -1;
    for (size_t i = 0; i < n; i++) {
        OrbisKernelModuleInfo info; memset(&info, 0, sizeof info); info.size = sizeof info;
        if (sceKernelGetModuleInfo(mods[i], &info) == 0 && !strcmp(info.name, name)) return mods[i];
    }
    return -1;
}

// /data/svbridge.ini: "pc=<ip>" and "switch=<ip>" lines, written by the plugin as it finds them (the
// network is searched, nobody needs to edit it). An older file: a bare first line is the PC.
#define CONFIG "/data/svbridge.ini"
static OrbisPthreadMutex g_cfglock;
static int is_pc(const uint8_t ip[4]) {   // the PC bridge scans for farms too: it is no Switch
    char s[16]; snprintf(s, sizeof s, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
    return !strcmp(s, g_pc_ip);
}
static void read_config(void) {
    char t[512]; int n = 0;
    int fd = sceKernelOpen(CONFIG, 0, 0);
    if (fd >= 0) { n = sceKernelRead(fd, t, sizeof t - 1); sceKernelClose(fd); }
    if (n < 0) n = 0;
    t[n] = 0;
    uint8_t sw[4][4]; int nsw = 0, line = 0;
    for (char *p = t, *l; (l = next_line(&p)); line++) {
        l[strcspn(l, "\r \t")] = 0;
        if (!*l) continue;
        char *v = strchr(l, '=') ? strchr(l, '=') + 1 : l;
        int pc = !strncmp(l, "pc=", 3) || (line == 0 && v == l);
        if (pc) snprintf(g_pc_ip, sizeof g_pc_ip, "%s", v);
        else if (nsw < 4 && sceNetInetPton(ORBIS_NET_AF_INET, v, sw[nsw]) == 1) nsw++;
    }
    int k = 0;
    for (int i = 0; i < nsw; i++) if (!is_pc(sw[i])) memcpy(sw[k++], sw[i], 4);   // the pc= line may come later
    nsw = k;
    sw_set_peers(sw, nsw);
    svlog("config: PC %s, %d Switch(es)\n", g_pc_ip[0] ? g_pc_ip : "unknown", nsw);
}
static void save_config(void) {
    char t[512]; uint8_t sw[4][4];
    scePthreadMutexLock(&g_cfglock);
    int nsw = sw_get_peers(sw), n = 0;
    if (g_pc_ip[0]) n += snprintf(t + n, sizeof t - n, "pc=%s\n", g_pc_ip);
    for (int i = 0; i < nsw; i++) if (!is_pc(sw[i])) n += snprintf(t + n, sizeof t - n, "switch=%d.%d.%d.%d\n", sw[i][0], sw[i][1], sw[i][2], sw[i][3]);
    int fd = sceKernelOpen(CONFIG, 0x0001 | 0x0200 | 0x0400, 0666);   // O_WRONLY | O_CREAT | O_TRUNC
    if (fd >= 0) { sceKernelWrite(fd, t, n); sceKernelClose(fd); }
    scePthreadMutexUnlock(&g_cfglock);
}

static void *install(void *arg) {
    int lib = -1;
    for (int t = 0; t < 120 && (lib = find_module("scePlayStation4.prx")) < 0; t++) sceKernelUsleep(250000);
    if (lib < 0) { svlog("scePlayStation4.prx not found: no hooks\n"); return 0; }
    int libc = find_module("libc.prx");
    if (libc >= 0) sceKernelDlsym(libc, "malloc", (void **)&game_malloc);
    int ok = 0;
    for (size_t i = 0; i < sizeof HOOKS / sizeof *HOOKS; i++) {
        void *addr = 0;
        if (sceKernelDlsym(lib, HOOKS[i].sym, &addr) != 0 || !addr) { svlog("missing %s\n", HOOKS[i].sym); continue; }
        if (HOOKS[i].hook == (void *)h_ResponseGetDone) {
            // push rbp; mov rbp,rsp; mov rdi,[rdi+8]; call rel32; xor al,1; pop rbp; ret
            const uint8_t *c = addr;
            if (c[8] == 0xE8 && c[13] == 0x34 && c[14] == 0x01) resp_busy = (void *)(c + 13 + *(const int32_t *)(c + 9));
            else { svlog("GetDone has unexpected code: not hooked\n"); continue; }
        }
        Detour *d = malloc(sizeof(Detour));
        Detour_Construct(d, DetourMode_x64);
        Detour_DetourFunction(d, (uint64_t)addr, HOOKS[i].hook);
        ok++;
    }
    svlog("hooked %d/%d functions\n", ok, (int)(sizeof HOOKS / sizeof *HOOKS));
    Notify(TEX_ICON_SYSTEM, "%s", g_pluginDesc);
    return 0;
}

int32_t attr_public plugin_load(int32_t argc, const char *argv[]) {
    scePthreadMutexInit(&g_loglock, NULL, "svbridge_log");
    g_log = sceKernelOpen("/data/svbridge.log", 0x0601 /* O_WRONLY|O_CREAT|O_TRUNC */, 0666);
    scePthreadMutexInit(&g_qlock, NULL, "svbridge_q");
    scePthreadMutexInit(&g_slock, NULL, "svbridge_s");
    scePthreadMutexInit(&g_linklock, NULL, "svbridge_link");
    scePthreadMutexInit(&g_evlock, NULL, "svbridge_ev");
    scePthreadMutexInit(&g_cfglock, NULL, "svbridge_cfg");
    read_config();
    M_host = (Member){HOST_ACCOUNT, 1, "PC", 1};
    M_me = (Member){0x50533450ULL /* "PS4P" */, 2, "PS4", 1};   // id 2 as a guest; 1 when hosting (see Create)
    for (int i = 0; i < MAX_GUESTS; i++) M_guest[i] = (Member){GUEST_ACCOUNT | i, (uint16_t)(2 + i), "", 0}, g_pi_sock[i] = -1;
    svlog("svbridge %x loaded\n", g_pluginVersion);
    OrbisPthread th;
    scePthreadCreate(&th, NULL, pi_listen, NULL, "svbridge_pil");
    scePthreadCreate(&th, NULL, install, NULL, "svbridge_install");
    return 0;
}

int32_t attr_public plugin_unload(int32_t argc, const char *argv[]) { return 0; }
s32 attr_module_hidden module_start(s64 argc, const void *args) { return 0; }
s32 attr_module_hidden module_stop(s64 argc, const void *args) { return 0; }
