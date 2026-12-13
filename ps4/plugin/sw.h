// The Switch side, done on the PS4 itself (no PC): ldn_mitm + Pia, the port of sv_join.py run_host/run_join.
#pragma once
#include <stdint.h>

typedef struct {
    uint8_t ip[4];
    char host[64], farmName[128], farmhands[256];
    int farmType, date, newFarmhands;
} SwFarm;

// Switch IPs to reach by unicast besides broadcast (from /data/svbridge.ini)
void sw_set_peers(const uint8_t (*ips)[4], int n);
int sw_get_peers(uint8_t (*ips)[4]);   // clears the dirty flag
int sw_peers_dirty(void);              // a Switch was learned since the last sw_get_peers
// The PC bridge: probes ip (if set), with sweep the whole network; 1 and the PC's IP in ip when found.
int sw_find_pc(char *ip, int cap, int sweep);
// PS4 hosts: answer Switch scans with our farm and seat one Switch as a guest.
void sw_host_start(void);
// PS4 joins: Switch farms on the network (skip_ip: the PC, whose bridge answers scans too).
int sw_scan(SwFarm *out, int max, const char *skip_ip);
int sw_join(const SwFarm *f);            // 1 once the Switch has seated us (SyncNetwork)
void sw_stop(void);                      // either mode; leaves the Switch's farm properly
int sw_send(const uint8_t *msg, int n);  // one Stardew message to the Switch

// main.c provides these
void sw_deliver(const uint8_t *msg, int n);   // a Stardew message from the Switch
void sw_guest(int arrived, const char *name); // host mode: the Switch is seated / left (name = its account)
void sw_lost(void);                           // join mode: the Switch host is gone
const char *user_name(void);                 // main.c: the PS4 account name
int sw_lobby(char *out, int cap);             // host mode: "PS4\nfarmName\n<v>\n..." (0: no farm yet)
void svlog(const char *fmt, ...);
