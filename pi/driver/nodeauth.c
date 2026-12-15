/*
 * Stardew Pi: keep the firmware from kicking consoles that our (software, monitor-mode) access point serves.
 *
 * The firmware sees a console's association request addressed to its own MAC. It knows nothing about our
 * software AP, so it answers "class 2/3 frame from a station that is not authenticated/associated" with its
 * own deauthentication (reason 6 / 7). The Switch 1 obeys that and then refuses our association response
 * (it sends reason 6 back). This hook sits at the entry of wlc_txfifo, the one exit for every frame the chip
 * sends, and drops exactly those deauth/disassoc frames. Everything else continues into the original code.
 *
 * Goes into nexmon/patches/bcm43430a1/7_45_41_46/nexmon/src/ (firmware 7.45.41.46 only).
 */
#pragma NEXMON targetregion "patch"

#include <firmware_version.h>
#include <wrapper.h>
#include <structs.h>
#include <patcher.h>
#include <helper.h>

unsigned int nodeauth_dropped = 0;

/* 802.11 deauth (0xC0) or disassoc (0xA0), sender == bssid, reason 6 or 7 */
static int
class_error_deauth(unsigned char *h)
{
    int i;
    if ((h[0] != 0xC0 && h[0] != 0xA0) || (h[1] & ~0x08))
        return 0;
    for (i = 0; i < 6; i++)
        if (h[10 + i] != h[16 + i])
            return 0;
    return h[25] == 0 && (h[24] == 6 || h[24] == 7);
}

/* -> 1: dropped (packet freed, wlc_txfifo must not run), 0: send as usual */
int
nodeauth_filter(struct wlc_info *wlc, int fifo, struct sk_buff *p, void *txh)
{
    unsigned char *d = (unsigned char *) p->data;
    int i;
    /* the 802.11 header follows the chip's TX header + PLCP; its size is not documented for this chip,
       so look for it in the first bytes (an exact deauth pattern: no false hits in a TX header) */
    for (i = 0; i <= 160 && i + 26 <= p->len; i += 2) {
        if (class_error_deauth(d + i)) {
            nodeauth_dropped++;
            pkt_buf_free_skb(wlc->osh, p, 0);
            return 1;
        }
    }
    return 0;
}

/* wlc_txfifo starts at 0xf680 with "stmdb sp!, {r0,r1,r2,r4-r9,lr}" (nexmon's wrapper reserves those 4 bytes),
   then "mov r6, r1; ldr r1, [r2, #40]" at 0xf684, replaced by a branch here. To drop: undo the stmdb and
   return to the caller. Else: redo the two instructions and continue at 0xf688. */
__attribute__((naked)) void
nodeauth_txfifo_hook(void)
{
    asm(
        "push {r0-r3}\n"
        "bl nodeauth_filter\n"
        "cmp r0, #0\n"
        "pop {r0-r3}\n"
        "beq 1f\n"
        "pop {r0, r1, r2, r4, r5, r6, r7, r8, r9, pc}\n"
        "1:\n"
        "mov r6, r1\n"
        "ldr r1, [r2, #40]\n"
        "b b_nodeauth_txfifo + 4\n"
    );
}

__attribute__((at(0xf684, "", CHIP_VER_BCM43430a1, FW_VER_7_45_41_46)))
BPatch(nodeauth_txfifo, nodeauth_txfifo_hook);
