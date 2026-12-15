#!/usr/bin/env python3
"""
STAGE 1 of the Pi crossplay bridge: host the Stardew LDN farm on the Pi's RF radio
so a Switch 2 (native LDN, no ldn_mitm) can SEE it and join at the LDN layer.

Uses kinnay ldn APNetwork/MonitorAP, with two Pi-chip adaptations proven in run_node.py:
  * a single plain monitor vif (brcmfmac/nexmon rejects the factory active+2nd-vif path)
  * the AP MAC forced to the chip burned-in HW MAC, so the hw filter auto-ACKs the
    Switch unicast auth/assoc (monitor vifs have a zero MAC that never gets ACKed).

The radio data key is derive_data_key(server_random, "StardewForever!\\x00") - the real
Stardew securityConfig passphrase recovered from ldn_mitm.log (verified 448/449 frames).

Run live (as root):   echo <pw> | sudo -S -p "" bash ~/stardew/run_rf_host.sh
Offline crypto check:  ~/stardew/venv/bin/python rf_host.py --selftest
"""
import sys, os, trio, secrets, ldn
from ldn import wlan
from ldn.wlan import MACAddress, DataFrame, EthernetFrame, SNAPHeader
import ldn_mon  # installs the nexmon FCS-strip monkeypatch
import ldn_qos

BASE = os.path.dirname(os.path.abspath(__file__))
# prod.keys: on the SD card's boot partition (visible from Windows) or next to the scripts
KEYS_PATH = next((p for p in ("/boot/firmware/prod.keys", "/boot/prod.keys", os.path.join(BASE, "prod.keys"))
                  if os.path.exists(p)), os.path.join(BASE, "prod.keys"))
PASSPHRASE = bytes.fromhex("53746172646577466f72657665722100")  # "StardewForever!\x00"
STARDEW_LCID = 0x0100e65002bb8000
# A real Stardew farm advertisement captured from the live farm (farmName "hub"),
# extracted verbatim to appdata.bin (194 bytes) by extract_appdata.py.
# shortcut: replays the captured host Pia blob, so its session ids are stale -> good
# enough for Switch 2 to LIST; a valid per-session Pia blob needs the Pia host (Stage 2).
APP_DATA = open(os.path.join(BASE, "appdata.bin"), "rb").read()
CHANNEL = int(os.environ.get("CH", "11"))
# Data frames at 24 Mbit/s (radiotap rate, 500 kbit/s units). Without a rate nexmon injects at
# 1 Mbit/s (~73 KB/s measured): Pia's bursts overflowed ldn-tap (80% dropped) -> 8 KB/s joins.
DATA_RATE = int(os.environ.get("RATE", "48"))
MGMT_RATE = 0   # 6 Mbit/s for unicast management replies

# Info-elements from a real Stardew (Switch) beacon, captured 2026-12-14.
REAL_BEACON_IES = {
    0:  bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    1:  bytes.fromhex("82848b962430486c"),
    3:  bytes.fromhex("0b"),
    5:  bytes.fromhex("01020000"),
    7:  bytes.fromhex("4a5020010d14"),
    32: bytes.fromhex("00"),
    35: bytes.fromhex("1100"),
    42: bytes.fromhex("04"),
    50: bytes.fromhex("0c121860"),
    48: bytes.fromhex("0100000fac040100000fac040100000fac020c00"),
    45: bytes.fromhex("000017ff00000000000000000000000000000000000000000000"),
    61: bytes.fromhex("0b080400000000000000000000000000000000000000"),
    127: bytes.fromhex("0400000000000040"),
    221: bytes.fromhex("0050f2020101810003a6000027a4000042435e0062322f00"),
}


# The association response a REAL Stardew host (Switch 2) sent a Switch 1, byte for byte and in its order
# (captures/real_20261215_135837.pcap). The stock rates-only response made Switch 1 retry + deauth; a guess
# built from the beacon IEs (cap 0x511) made Switch 2 deauth (reason 3).
REAL_ASSOC_CAP = 0x0411
REAL_ASSOC_IES = bytes.fromhex(
    "010882848b960c121824" "32043048606c" "2a0100"
    "2d1a0d0903ff00000000000000000000000100000000000000000000"
    "3d160b000400000000000000000000000000000000000000"
    "7f0100" "dd180050f2020101800003a4000027a4000042435e0062322f00")


# Per-frame trace (ms timestamps) of everything to/from these consoles, to compare with a real recording.
TRACE = {bytes.fromhex(m.replace(":", "")) for m in os.environ.get("TRACE", "").split(",") if m}
T0 = __import__("time").monotonic()


OUR_MAC = bytes.fromhex(open(os.path.join(BASE, "ap_mac")).read().strip().replace(":", "")) if os.path.exists(os.path.join(BASE, "ap_mac")) else bytes.fromhex(open("/sys/class/net/wlan0/address").read().strip().replace(":", ""))


def trace(direction, raw):
    if not TRACE:
        return
    if (raw[0] >> 2) & 3 == 1 and len(raw) >= 10:   # control (ACK/CTS/RTS): only RA is always there
        if raw[4:10] in TRACE or raw[4:10] == OUR_MAC:
            print("  [TRACE %8.1f ms] %s ctrl sub=%d ra=%s ta=%s" % ((__import__("time").monotonic() - T0) * 1000,
                  direction, raw[0] >> 4, raw[4:10].hex(), raw[10:16].hex() if len(raw) >= 16 else "-"), flush=True)
        return
    if len(raw) >= 16 and (raw[4:10] in TRACE or raw[10:16] in TRACE):
        fc = raw[0]
        kind = {0: "mgmt", 1: "ctrl", 2: "data"}.get((fc >> 2) & 3, "?")
        print("  [TRACE %8.1f ms] %s %s sub=%d flags=%02x a1=%s a2=%s len=%d %s" % (
            (__import__("time").monotonic() - T0) * 1000, direction, kind, fc >> 4, raw[1],
            raw[4:10].hex(), raw[10:16].hex(), len(raw), raw[24:40].hex()), flush=True)


class QosRaw:
    """A QoS data frame (subtype 8), kept raw: kinnay ldn's DataFrame only parses subtype 0."""
    def __init__(self, raw):
        self.raw = raw


def mac_bytes(m):
    return bytes(m._address)


class RealAssocResponse(wlan.AssociationResponse):
    def encode(self):
        return super().encode() + REAL_ASSOC_IES   # elements left empty: raw IEs keep the real order


def build_param(keys, server_random):
    p = ldn.CreateNetworkParam()
    p.keys = keys
    p.protocol = 3
    p.version = 4
    p.security_mode = ldn.SECURITY_MODE_PROD
    p.local_communication_id = STARDEW_LCID
    p.scene_id = 0
    p.ssid = secrets.token_bytes(16)
    p.server_random = server_random
    p.password = PASSPHRASE
    p.channel = CHANNEL
    p.max_participants = 4
    p.application_data = APP_DATA
    p.app_version = 1
    p.name = b"Stardew Pi"
    p.platform = ldn.PLATFORM_NX
    p.accept_policy = ldn.ACCEPT_ALL
    p.enable_challenge = True
    p.phyname = open("/sys/class/net/wlan0/phy80211/name").read().strip()
    p.ifname = "ldn"
    p.ifname_tap = "ldn-tap"
    return p


def selftest():
    """Prove the radio crypto path: derive the key, encrypt a broadcast data frame
    the way MonitorAP does, then decrypt it back."""
    keys = ldn.load_keys(KEYS_PATH)
    kd = ldn.KeyDerivation(keys, 3)
    sr = secrets.token_bytes(16)
    key = kd.derive_data_key(sr, PASSPHRASE)
    snap = SNAPHeader(); snap.protocol = 0x0800; snap.payload = b"stardew-pi-loopback"
    d = DataFrame()
    d.target = MACAddress("FF:FF:FF:FF:FF:FF")
    d.source = MACAddress("02:11:22:33:44:55")
    d.bssid = d.source
    d.payload = snap.encode()
    d.fromds = True
    d.encrypt(key, 1, 1)  # nonce 1, key_id 1 for broadcast, as MonitorAP.send_data does
    raw = d.encode()
    d2 = DataFrame(); d2.decode(raw); d2.decrypt(key)
    snap2 = SNAPHeader(); snap2.decode(d2.payload)
    assert snap2.payload == b"stardew-pi-loopback", "loopback payload mismatch"
    print("SELFTEST OK: data_key=%s  broadcast encrypt/decrypt round-trips" % key.hex())


async def main():
    keys = ldn.load_keys(KEYS_PATH)
    hwmac = MACAddress(open("/sys/class/net/wlan0/address").read().strip())
    # Experiment: host on the firmware AP interface's own MAC (ap_mac file) instead of the chip MAC. Frames to
    # the chip MAC reach the firmware's station logic, which deauths consoles it didn't authenticate itself
    # (reason 6 on assoc, 7 on data: Switch 1 sees 2 ACKs after our single assoc response).
    if os.path.exists(os.path.join(BASE, "ap_mac")):
        hwmac = MACAddress(open(os.path.join(BASE, "ap_mac")).read().strip())
    server_random = secrets.token_bytes(16)
    param = build_param(keys, server_random)
    kd = ldn.KeyDerivation(keys, param.protocol)
    wlan_key = kd.derive_data_key(server_random, PASSPHRASE)
    print("phy=%s ch=%d bssid(hwmac)=%s" % (param.phyname, CHANNEL, hwmac), flush=True)
    print("ssid=%s server_random=%s" % (param.ssid.hex(), server_random.hex()), flush=True)
    print("data_key=%s" % wlan_key.hex(), flush=True)

    # Force the AP MAC to the chip HW MAC so Switch unicast gets hw-ACKed.
    stats = {"beacon": 0, "action": 0, "other": 0}

    class HwMonitorAP(wlan.MonitorAP):
        def address(self):
            return hwmac

        def _create_beacon_frame(self):
            # Match a real Stardew beacon's info-elements exactly: the stock
            # MonitorAP beacon omits country/HT/ext-cap/WMM tags, and Switch 2's
            # LDN scanner won't list a farm whose beacon lacks them (proven: our
            # minimal beacon = invisible; verbatim real frames = "hub" appears).
            from ldn.wlan import BeaconFrame
            ies = {k: bytes(v) for k, v in REAL_BEACON_IES.items()}
            ies[3] = bytes([CHANNEL])  # DS param = our channel
            frame = BeaconFrame()
            frame.source = self.address()
            frame.beacon_interval = 100
            frame.capability_information = 0x511
            frame.elements = ies
            return frame

        async def send_frame(self, frame):
            t = type(frame).__name__
            if "Beacon" in t: stats["beacon"] += 1
            elif "Action" in t: stats["action"] += 1
            else: stats["other"] += 1
            # Unicast replies (auth/assoc/probe response) at 6 Mbit/s like the real Switch 2 host (OFDM). At the
            # default 1 Mbit/s the 130-byte assoc response got ACKed twice by Switch 1 (firmware resend?).
            if t in ("AuthenticationFrame", "RealAssocResponse", "AssociationResponse", "ProbeResponse") and MGMT_RATE:
                self._sequence_id = (self._sequence_id + 1) & 0xFFF
                frame.sequence_id = self._sequence_id
                async with self._monitor._lock:
                    return await self._monitor.send(wlan.RadiotapFrame(frame.encode(), rate=MGMT_RATE))
            if t != "DataFrame" or not DATA_RATE:
                return await super().send_frame(frame)
            self._sequence_id = (self._sequence_id + 1) & 0xFFF   # as MonitorAP.send_frame
            frame.sequence_id = self._sequence_id
            async with self._monitor._lock:
                await self._monitor.send(wlan.RadiotapFrame(frame.encode(), rate=DATA_RATE))

        def _create_association_response(self, address, aid):
            r = RealAssocResponse()
            r.source, r.target = self.address(), address
            r.capability_information, r.status_code, r.aid = REAL_ASSOC_CAP, 0, aid | 0xC000
            print("  [TX] AssociationResponse (real host copy) to %s aid=%d" % (address, aid), flush=True)
            return r

        async def send_data(self, frame):
            # The real host answers its stations with QoS data (key 0); broadcast stays plain data (key 1).
            if frame.target.is_broadcast() or self._key is None:
                return await super().send_data(frame)
            snap = SNAPHeader(); snap.protocol = frame.protocol; snap.payload = frame.payload
            self._data_nonce += 1
            self._sequence_id = (self._sequence_id + 1) & 0xFFF
            raw = ldn_qos.qos_encode(mac_bytes(frame.target), mac_bytes(self.address()), mac_bytes(frame.source),
                                     snap.encode(), self._key, self._data_nonce, self._sequence_id)
            stats["other"] += 1
            async with self._monitor._lock:
                await self._monitor.send(wlan.RadiotapFrame(raw, rate=DATA_RATE or None))

        async def _process_qos(self, raw):
            if raw[1] & 3 != 1 or raw[4:10] != mac_bytes(self.address()):
                return                                   # only toDS frames to us (not the neighbours)
            try:
                a1, a2, a3, prot, llc = ldn_qos.qos_decode(raw, self._key)
                snap = SNAPHeader(); snap.decode(llc)
            except Exception as e:
                print("  [QoS decrypt fail] %s" % e, flush=True)
                return
            eth = EthernetFrame()
            eth.source, eth.target = MACAddress(a2), MACAddress(a3)
            eth.protocol, eth.payload = snap.protocol, snap.payload
            await self._data_frames.put(eth)

        async def _process_frame(self, frame):
            if isinstance(frame, QosRaw):
                return await self._process_qos(frame.raw)
            src = getattr(frame, "source", None)
            if type(frame).__name__ not in ("DataFrame", "ProbeRequest"):
                if frame.__class__.__name__ in ("DeauthenticationFrame", "DisassociationFrame") \
                        and getattr(frame, "bssid", None) == self.address():
                    print("  [RX] %s from %s reason=%d (to us)" % (type(frame).__name__, src, frame.reason),
                          flush=True)
                elif getattr(frame, "bssid", None) == self.address() or "Deauth" not in type(frame).__name__:
                    print("  [RX] %s from %s" % (type(frame).__name__, src), flush=True)
            await super()._process_frame(frame)

        async def _process_data_frame(self, frame):
            # Real LDN never 802.11-associates: the join + game data arrive as
            # broadcast data frames. The stock MonitorAP drops data from any
            # station not in its assoc table, which kills the LDN connect. Accept
            # frames that belong to OUR network (bssid = us) - never touch the
            # neighbours' Wi-Fi (decrypting it fails the CCM MAC and crashed us).
            if frame.bssid != self.address():
                return
            if frame.target != self.address() and not frame.target.is_broadcast():
                return
            if frame.protected:
                if self._key is None:
                    return
                try:
                    frame.decrypt(self._key)
                except Exception as e:
                    print("  [SW2? decrypt fail] %s" % e, flush=True)
                    return
            from ldn.wlan import SNAPHeader as _SNAP
            try:
                snap = _SNAP(); snap.decode(frame.payload)
            except Exception:
                return
            eth = EthernetFrame()
            eth.source = frame.source; eth.target = frame.target
            eth.protocol = snap.protocol; eth.payload = snap.payload
            await self._data_frames.put(eth)

    async with wlan.create_factory() as factory:
        async with factory.create_monitor(param.phyname, param.ifname, CHANNEL) as mon:
            parse = mon._parse_frame
            send = mon.send
            async def send_traced(radiotap):
                trace("TX", radiotap.data)
                await send(radiotap)
            mon.send = send_traced
            ours, bcast = mac_bytes(hwmac), b"\xff" * 6
            def parse_qos(data, **kw):   # QoS data -> QosRaw (the library would drop it)
                trace("RX", data)
                # Drop what isn't ours on the raw bytes: the monitor hears every network on the channel, and the
                # library decoded each frame (~2.5 ms on the Pi 3) - with consoles playing that starved beacons,
                # adverts and handshake replies (measured: 15-25 adverts per 5 s instead of 50).
                if len(data) < 24:
                    return None
                kind, sub = (data[0] >> 2) & 3, data[0] >> 4
                if kind == 1:
                    return None                                   # ACK/RTS/CTS: the hardware handles them
                if kind == 0 and (sub not in (0, 2, 4, 10, 11, 12) or data[4:10] not in (ours, bcast)):
                    return None                                   # beacons and others' management frames
                if kind == 2 and ours not in (data[4:10], data[16:22]):
                    return None                                   # other networks' data
                if len(data) >= 26 and data[0] == 0x88:
                    return QosRaw(bytes(data))
                return parse(data, **kw)
            mon._parse_frame = parse_qos
            ap = HwMonitorAP(mon, param.ssid.hex(), CHANNEL, wlan_key, param.max_participants)
            async with ap.start():
                async with factory.create_tap(param.ifname_tap, hwmac, mtu=1400) as tap:
                    # A join bursts ~300 frames per console into ldn-tap; at the default 1000 two loading consoles
                    # overflowed it (a third dropped, measured) and resend timers stretched a join to ~40 s.
                    os.system("ip link set %s txqueuelen 10000" % param.ifname_tap)
                    network = ldn.APNetwork(ap, tap, param, kd)
                    async with network.start():
                        print("*** HOSTING Stardew farm on RF. Look for it on Switch 2 now. ***", flush=True)
                        async with trio.open_nursery() as nursery:
                            nursery.start_soon(watch_events, network, param, hwmac)
                            write_state(network, param, hwmac)
                            nursery.start_soon(follow_pc_farm, network, param, hwmac)
                            while True:
                                await trio.sleep(5)
                                info = network.info()
                                n = sum(1 for p in info.participants if p.connected)
                                print("  alive: participants=%d tx_beacon=%d tx_action=%d tx_data=%d" %
                                      (n, stats["beacon"], stats["action"], stats["other"]), flush=True)


STATE = os.path.join(BASE, "rf_session.json")


def write_state(network, param, hwmac):
    """For sv_join.py --host --rf: the Pia host seats the Switch from this file."""
    import json
    ps = network.info().participants
    st = dict(ssid=param.ssid.hex(), mac=str(hwmac), ip=ps[0].ip_address,
              guests=[p.ip_address for p in ps[1:] if p.connected], pc=PC["ip"], host_kind=PC["kind"],
              names={p.ip_address: p.name.decode("utf-8", "replace") for p in ps[1:] if p.connected})
    open(STATE + ".tmp", "w").write(json.dumps(st))
    os.replace(STATE + ".tmp", STATE)


PC = {"ip": None, "kind": None}   # the PC or PS4 hosting the farm ("pc"/"ps4"), found on the LAN (goes into the state file for rf_pia.py)


def find_pc():
    """-> (NetworkInfo, ip) of a PC bridge on the LAN, or None. The PC bridge (sv_join --host, started by
    the mod while the PC hosts) answers an ldn_mitm Scan broadcast. ldn_mitm Switches answer too: their
    host node is not named "PC Host", so they are skipped."""
    import socket
    sys.path.insert(0, os.path.join(BASE, "bridge"))
    from pia import ldn_mitm
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(1.0)
        s.sendto(ldn_mitm.build(ldn_mitm.SCAN), ("255.255.255.255", ldn_mitm.PORT))
        try:
            while True:
                data, frm = s.recvfrom(4096)
                kind, info = ldn_mitm.parse(data)
                if kind == ldn_mitm.SCAN_RESP and info[116:124] in (b"PC Host\0", b"PS4 Host"):
                    return info, frm[0], "ps4" if info[116:119] == b"PS4" else "pc"
        except (OSError, ValueError):
            return None


async def follow_pc_farm(network, param, hwmac):
    """Show the PC's real farm (name, host, date from the mod's lobby.txt) on the Switch."""
    sys.path.insert(0, os.path.join(BASE, "bridge"))
    from pia import ldn_mitm
    current = APP_DATA
    while True:
        found = await trio.to_thread.run_sync(find_pc)
        if found:
            info, ip, kind = found
            if (ip, kind) != (PC["ip"], PC["kind"]):
                PC.update(ip=ip, kind=kind)
                write_state(network, param, hwmac)
                print("  [FARM] %s host found at %s" % (kind.upper(), ip), flush=True)
            data = bytes(ldn_mitm.advertise_data(info))
            if data != current and 0 < len(data) <= 0x180:
                network.set_application_data(data)
                current = data
                print("  [FARM] advertising the PC farm: %r" % data[0x5c:].split(b"\n")[:4], flush=True)
        await trio.sleep(5)


async def watch_events(network, param, hwmac):
    while True:
        ev = await network.next_event()
        print("  [EVENT]", ev, flush=True)
        write_state(network, param, hwmac)


async def dump_tap(tap):
    while True:
        data = await tap.read()
        try:
            eth = wlan.EthernetFrame(); eth.decode(data)
            print("  [RF->TAP] %s->%s proto=0x%04x len=%d" %
                  (eth.source, eth.target, eth.protocol, len(eth.payload)), flush=True)
        except Exception:
            print("  [RF->TAP] raw %d bytes" % len(data), flush=True)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        trio.run(main)
