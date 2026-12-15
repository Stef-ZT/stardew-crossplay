#!/usr/bin/env python3
"""
Step 3: an unmodded Switch hosts Stardew co-op, the PC joins it through the Pi's radio.

  idle:   scan the air for a Stardew farm and write it to FARM_FILE: the host half (sv_join --host --pi-farm)
          answers the PC's and the PS4's ldn_mitm Scans (UDP 11452) with it, so it shows in their farm lists.
  join:   the PC bridge (sv_join --join <pi>) connects to TCP 24646 -> the Pi joins the farm over the air
          with the firmware's station (ldn_brcm, iface "ldn") and runs the Pia joiner (sv_join.run_join)
          with the PC game's length-prefixed frames on that TCP socket.
Run as root: venv/bin/python rf_join.py
"""
import os, re, sys, socket, threading, time
import trio, ldn


sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "bridge"))
import ldn_brcm                              # ldn.connect() on brcmfmac (firmware station mode)
import sv_join
from pia import ldn_mitm

PHY = open("/sys/class/net/wlan0/phy80211/name").read().strip()
HWMAC = open("/sys/class/net/wlan0/address").read().strip()
STARDEW = {0x0100e65002bb8000}
RADIO_PW = b"StardewForever!\x00"
BASE = os.path.dirname(os.path.abspath(__file__))
# prod.keys: on the SD card's boot partition (visible from Windows) or next to the scripts
KEYS_PATH = next((p for p in ("/boot/firmware/prod.keys", "/boot/prod.keys", os.path.join(BASE, "prod.keys"))
                  if os.path.exists(p)), os.path.join(BASE, "prod.keys"))
GAME_PORT = 24646                             # the PC bridge (or the host half for a PS4) connects here to join
FARM_FILE = os.path.join(BASE, "rf_farm.bin")  # the farm on the air, for the host half; stale after 15 s

def log(*a):
    print(*a, flush=True)


def farm_info(net):
    """The farm as an ldn_mitm NetworkInfo, for the host half (sv_join --host --pi-farm FARM_FILE) that answers
    the PC's and PS4's scans with it."""
    info = bytearray(ldn_mitm.NETWORK_INFO_SIZE)
    info[0x10:0x20] = net.ssid
    info[0x20:0x26] = net.address.encode()
    info[103] = sum(p.connected for p in net.participants)
    info[ldn_mitm.OFF_ADVERTISE_SIZE:ldn_mitm.OFF_ADVERTISE_SIZE + 2] = len(net.application_data).to_bytes(2, "little")
    info[ldn_mitm.OFF_ADVERTISE_DATA:ldn_mitm.OFF_ADVERTISE_DATA + len(net.application_data)] = net.application_data
    return bytes(info)


async def find_farm(keys):
    while True:
        try:
            for n in await ldn.scan(keys, phyname=PHY, ifname="ldn", channels=[1, 6, 11]):
                if n.local_communication_id in STARDEW:
                    return n
        except Exception as e:
            log("scan error:", e)
            await trio.sleep(1)


def ip_from_host(ssid, host_ip, known, timeout=4):
    """The host's Pia connection request (Net 0x11, broadcast every 0.5 s) lists every station's IP: ours is the
    one that is neither the host nor a player we saw before joining. Exact, unlike guessing the LDN slot
    (the host keeps slots of earlier attempts for a while)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", sv_join.PIA_PORT)); s.settimeout(0.5)
    link = sv_join.PiaLink(None, ssid, "0.0.0.0", lambda **k: None)
    end = time.monotonic() + timeout
    try:
        while time.monotonic() < end:
            try:
                dg, frm = s.recvfrom(65535)
            except socket.timeout:
                continue
            msgs = link.decode(dg, frm[0])[1]
            for m in msgs if isinstance(msgs, list) else []:
                if m.proto == 1 and m.payload[1:2] == b"\x11":
                    ips = {socket.inet_ntoa(x[:4]) for x in re.findall(rb"\xa9\xfe..\0{12}", m.payload, re.S)}
                    new = sorted(ips - {host_ip} - set(known))
                    log("[pia] host station list %s -> ours %s" % (sorted(ips), new))
                    if len(new) == 1:
                        return new[0]
    finally:
        s.close()
    return None


async def play(keys, net, pc):
    """Join the farm with the firmware's own station (ldn_brcm) and run the Pia join for the PC over it.
    The firmware must be the one associated: as a monitor-mode station it deauths the host itself."""
    param = ldn.ConnectNetworkParam(keys=keys, network=net, password=RADIO_PW, name=b"PC",
                                    app_version=net.app_version, phyname=PHY, ifname="ldn")
    async with ldn.connect(param) as sta:
        ip = getattr(sta, "ip_guess", None) or sta.participant().ip_address
        host_ip = sta.info().participants[0].ip_address
        known = [p.ip_address for p in net.participants[1:] if p.connected]
        real = await trio.to_thread.run_sync(ip_from_host, net.ssid, host_ip, known)
        if real and real != ip:
            log("[ldn] the host gave us %s, not %s: readdressing" % (real, ip))
            await trio.run_process(["ip", "addr", "flush", "dev", "ldn"])
            await trio.run_process(["ip", "addr", "add", real + "/24", "brd", real.rsplit(".", 1)[0] + ".255",
                                    "dev", "ldn"])
            ip = real
        log("[ldn] joined the farm: we are %s, host %s" % (ip, host_ip))
        sv_join.CAPTURE = bool(os.environ.get("CAPTURE"))   # CAPTURE=1: every Pia message to bridge/ (debugging)
        stop = threading.Event()
        pc.setblocking(False)
        try:
            await trio.to_thread.run_sync(lambda: sv_join.run_join(
                host_ip, 10 ** 9, ssid=net.ssid, our_mac=sta._interface.address().encode(), game_sock=pc,
                stop=stop), abandon_on_cancel=True)
        finally:
            stop.set()


async def main():
    keys = ldn.load_keys(KEYS_PATH)
    state = {}
    srv = trio.socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    await srv.bind(("0.0.0.0", GAME_PORT)); srv.listen(1)
    if True:
        while True:
            log("looking for a Switch hosting Stardew co-op on the air ...")
            net = await find_farm(keys)
            if state.get("net") is None or state["net"].address != net.address:
                log("*** farm on the air: host %s ch%d, %d player(s). Pick it in the PC's Co-op list. ***"
                    % (net.address, net.channel, sum(p.connected for p in net.participants)))
            state["net"] = net
            open(FARM_FILE + ".tmp", "wb").write(farm_info(net)); os.replace(FARM_FILE + ".tmp", FARM_FILE)
            conn = None
            with trio.move_on_after(5):        # re-scan every 5 s while nobody joins
                conn, frm = await srv.accept()
            if conn is None:
                continue
            log("the PC bridge at %s wants to join" % frm[0])
            pc = socket.socket(fileno=conn.detach())
            pc.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            busy = os.path.join(BASE, "join_busy")   # piauto.py: don't switch modes while someone plays
            open(busy, "w").write(frm[0])
            try:
                await play(keys, net, pc)
            except BaseException as e:
                if isinstance(e, KeyboardInterrupt): raise
                import traceback; traceback.print_exception(e)
                log("join ended:", type(e).__name__, e)
            pc.close()
            os.remove(busy)
            state["net"] = None

if __name__ == "__main__":
    trio.run(main)
