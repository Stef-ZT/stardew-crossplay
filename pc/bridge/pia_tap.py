#!/usr/bin/env python3
"""Stardew (Switch) Pia LDN tap: decrypt Pia packets, offline (pcap) or live (join relay).

Needs: pip install cryptography zstandard    (Python 3.14 has zstd built-in, no install)

Offline:  python pia_tap.py --pcap capture.pcapng [--sync sync_xxx.bin]
Live:     python pia_tap.py --join <SWITCH_LAN_IP>        (run on the Windows PC)

Live mode joins the ldn_mitm relay as node "PC" (like ldn_fakeclient.ps1), learns the
session SSID from SyncNetwork, then listens on UDP 12345 and decrypts every Pia packet
the Switch sends, decompressing the zstd payload.
"""
import sys, os, struct, socket, select, argparse, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pia_crypto as pc

RELAY_PORT = 11452
GAME_PORT  = 12345
RELAY_MAGIC = 0x11451400
LPT_SCAN, LPT_SCANRESP, LPT_CONNECT, LPT_SYNC = 0, 1, 2, 3

def log(s): print("%s %s" % (time.strftime("%H:%M:%S"), s), flush=True)

def expand_rle(data):  # ldn_mitm: a 0x00 byte is followed by a count of extra zero bytes
    out = bytearray(); i = 0
    while i < len(data):
        out.append(data[i])
        if data[i] == 0:
            i += 1
            if i < len(data): out.extend(b"\x00" * data[i])
        i += 1
    return bytes(out)

def ssid_from_networkinfo(ni):   # NetworkInfo (0x480): sessionId is 16 bytes at offset 0x10
    return ni[0x10:0x20] if len(ni) >= 0x20 else None

def show(pkt, ssid, src_ip, label):
    pt = pc.decrypt(pkt, ssid, src_ip)
    if pt is None:
        log("  [%s] %d bytes from %s: Pia packet but DECRYPT FAILED (tag mismatch / wrong ssid)" % (label, len(pkt), src_ip))
        return
    kind, data = pc.unpad_and_decompress(pt)
    log("  [%s] from %s: DECRYPTED %d bytes -> %s %d bytes" % (label, src_ip, len(pt), kind, len(data) if isinstance(data, (bytes, bytearray)) else 0))
    if isinstance(data, (bytes, bytearray)):
        log("      %s" % data[:96].hex(" "))

# ---------------- offline pcap ----------------
def pcap_frames(path):
    d = open(path, "rb").read(); o = 0; links = []
    while o + 12 <= len(d):
        bt, bl = struct.unpack_from("<II", d, o)
        if bl == 0: break
        if bt == 1: links.append(struct.unpack_from("<H", d, o + 8)[0])
        elif bt == 6:
            iface, th, tl, cap = struct.unpack_from("<IIII", d, o + 8)
            yield links[iface] if iface < len(links) else 1, d[o + 28:o + 28 + cap]
        o += bl

def l3(link, f):
    if link == 1 and len(f) >= 14 and f[12:14] == b"\x08\x00": return f[14:]
    if link == 101 or (f and f[0] >> 4 == 4): return f
    return None

def run_pcap(path, sync_file):
    ssid = None
    if sync_file:
        ssid = ssid_from_networkinfo(open(sync_file, "rb").read())
        log("ssid from %s: %s" % (sync_file, ssid.hex()))
    npia = 0
    for link, f in pcap_frames(path):
        ip = l3(link, f)
        if not ip or ip[0] >> 4 != 4: continue
        ihl = (ip[0] & 15) * 4; proto = ip[9]; tot = struct.unpack_from(">H", ip, 2)[0]
        src = ".".join(map(str, ip[12:16])); l4 = ip[ihl:tot]
        if proto != 17 or len(l4) < 8: continue
        sp, dp = struct.unpack_from(">HH", l4); payload = l4[8:]
        # learn ssid from a relay ScanResp/SyncNetwork carried on 11452
        if (sp == RELAY_PORT or dp == RELAY_PORT) and len(payload) >= 12 and struct.unpack_from("<I", payload, 0)[0] == RELAY_MAGIC:
            t = payload[4]; ln = struct.unpack_from("<H", payload, 6)[0]; body = payload[12:12 + ln]
            if payload[5]: body = expand_rle(body)
            if t in (LPT_SCANRESP, LPT_SYNC) and len(body) >= 0x20:
                s = ssid_from_networkinfo(body)
                if s and s != ssid: ssid = s; log("learned ssid from relay %s packet: %s" % (t, ssid.hex()))
            continue
        if payload[:4] == pc.PIA_MAGIC:
            npia += 1
            if ssid is None:
                log("  Pia packet #%d from %s:%d but no ssid yet (need --sync or a ScanResp in the pcap)" % (npia, src, sp)); continue
            show(payload, ssid, src, "pcap %s:%d->:%d" % (src, sp, dp))
    log("done: %d Pia packets seen" % npia)

# ---------------- live join ----------------
def build_connect(my_ip, name="PC", comm_version=1):
    ipb = bytes(reversed(socket.inet_aton(my_ip)))     # IP as little-endian u32
    node = bytearray(64)
    node[0:4] = ipb
    node[4:6] = b"\x02\x00"; node[6:10] = ipb           # MAC = 02 00 + reversed ip
    node[11] = 1                                        # isConnected
    nm = name.encode()[:32]; node[12:12 + len(nm)] = nm
    struct.pack_into("<h", node, 46, comm_version)
    pkt = bytearray(12 + 64)
    struct.pack_into("<I", pkt, 0, RELAY_MAGIC); pkt[4] = LPT_CONNECT
    struct.pack_into("<H", pkt, 6, 64); node and pkt.__setitem__(slice(12, 12 + 64), bytes(node))
    return bytes(pkt)

def local_ip_for(host_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.connect((host_ip, RELAY_PORT)); return s.getsockname()[0]
    finally: s.close()

def run_live(host_ip, comm_version):
    me = local_ip_for(host_ip)
    log("joining %s as node 'PC' (%s)" % (host_ip, me))
    tcp = socket.create_connection((host_ip, RELAY_PORT), timeout=10)
    tcp.sendall(build_connect(me, "PC", comm_version))
    log("sent Connect; watch the Switch screen for 'PC' to appear")
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind(("0.0.0.0", GAME_PORT))
    log("listening for Pia data on UDP %d" % GAME_PORT)
    ssid = None; buf = b""
    tcp.setblocking(False); udp.setblocking(False)
    while True:
        r, _, _ = select.select([tcp, udp], [], [], 1.0)
        if tcp in r:
            try: chunk = tcp.recv(4096)
            except BlockingIOError: chunk = b""
            if chunk == b"" and not r: log("relay closed"); break
            buf += chunk
            while len(buf) >= 12 and struct.unpack_from("<I", buf, 0)[0] == RELAY_MAGIC:
                ln = struct.unpack_from("<H", buf, 6)[0]
                if len(buf) < 12 + ln: break
                t = buf[4]; body = buf[12:12 + ln]
                if buf[5]: body = expand_rle(body)
                buf = buf[12 + ln:]
                if t == LPT_SYNC and len(body) >= 0x20:
                    s = ssid_from_networkinfo(body)
                    if s != ssid: ssid = s; log("SyncNetwork: ssid=%s players=%d" % (ssid.hex(), body[103]))
                else:
                    log("relay packet type %d (%d bytes)" % (t, len(body)))
        if udp in r:
            try: data, addr = udp.recvfrom(65535)
            except BlockingIOError: data = None
            if data and data[:4] == pc.PIA_MAGIC:
                if ssid is None: log("  Pia packet from %s but no ssid yet" % addr[0]); continue
                show(data, ssid, addr[0], "live")
            elif data:
                log("  non-Pia UDP from %s (%d bytes): %s" % (addr[0], len(data), data[:16].hex(" ")))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap"); ap.add_argument("--sync")
    ap.add_argument("--join"); ap.add_argument("--version", type=int, default=1)
    a = ap.parse_args()
    if a.pcap: run_pcap(a.pcap, a.sync)
    elif a.join: run_live(a.join, a.version)
    else: ap.print_help()

if __name__ == "__main__":
    main()
