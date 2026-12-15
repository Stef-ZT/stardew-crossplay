"""
Makes ldn.connect() work on brcmfmac (FullMAC, e.g. Pi 3B + nexmon).
brcmfmac has no NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211, so CONNECT with it fails
with EINVAL. Instead the LDN authentication frames (ethertype 0x88B7) go through a plain
AF_PACKET socket on the station interface. Import this module before ldn.connect().
"""
import contextlib, socket, sys
import trio
from ldn import wlan, util
from netlink import nl80211

_STRIP = (nl80211.NL80211_ATTR_CONTROL_PORT, nl80211.NL80211_ATTR_CONTROL_PORT_ETHERTYPE,
          nl80211.NL80211_ATTR_CONTROL_PORT_OVER_NL80211)


class _WlanProxy:
    """nl80211 wrapper for one Station: drops what brcmfmac rejects, logs instead of failing."""
    def __init__(self, inner):
        self._inner = inner

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def request(self, cmd, attrs=None, *a, **kw):
        if cmd == nl80211.NL80211_CMD_CONNECT:
            attrs = {k: v for k, v in attrs.items() if k not in _STRIP}
            # FullMAC needs WPA_VERSIONS=WPA2 so the firmware builds a real RSN (id 48)
            # in the assoc (only id-221 is possible via the vndr path). The resulting
            # 4-way port block is handled by authorizing the SCB right after assoc.
            if nl80211.NL80211_ATTR_CIPHER_SUITES_PAIRWISE in attrs:
                attrs[nl80211.NL80211_ATTR_WPA_VERSIONS] = 2
        try:
            return await self._inner.request(cmd, attrs, *a, **kw)
        except OSError as e:
            # brcmfmac: SET_STATION (authorized) / REGISTER_FRAME may be unsupported; the
            # firmware opens the port itself once the keys are installed.
            if cmd in (nl80211.NL80211_CMD_SET_STATION, nl80211.NL80211_CMD_REGISTER_FRAME):
                print(f"[ldn_brcm] nl80211 cmd {cmd} not supported ({e}), continuing",
                      file=sys.stderr, flush=True)
                return []
            raise


_orig_init = wlan.Station.__init__


def _init(self, wlan_, *args, **kw):
    _orig_init(self, _WlanProxy(wlan_), *args, **kw)
    self._pkt = None


async def _send_custom_frame(self, addr, frame):
    eth = bytes(addr) + bytes(self.address()) + wlan.ETH_P_OUI.to_bytes(2, "big")
    await self._pkt.send(eth + frame)


async def _recv_packets(self):
    while True:
        data = await self._pkt.recv(4096)
        if len(data) > 14 and data[12:14] == wlan.ETH_P_OUI.to_bytes(2, "big"):
            self.rx_oui = getattr(self, "rx_oui", 0) + 1
            print(f"[ldn_brcm] <- 0x88B7 frame #{self.rx_oui} from {wlan.MACAddress(data[6:12])} "
                  f"len {len(data)-14}", file=sys.stderr, flush=True)
            await self._events.put(
                wlan.CustomFrameEvent(wlan.MACAddress(data[6:12]), data[14:]))


@contextlib.asynccontextmanager
async def _connect(self):
    await self.up()
    self.disable_ipv6()
    # LDN association misses the auth handshake if the firmware sleeps; keep the radio awake
    await trio.run_process(["iw", "dev", self._name, "set", "power_save", "off"], check=False)
    self._pkt = trio.socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                   socket.htons(wlan.ETH_P_OUI))
    await self._pkt.bind((self._name, wlan.ETH_P_OUI))
    # cfg80211 drops a FullMAC connect result whose BSS it has never scanned (WARN in
    # __cfg80211_connect_result), so put the LDN AP into the BSS table first.
    freq = str(wlan.Channels[self._channel])
    for _ in range(5):
        r = await trio.run_process(["iw", "dev", self._name, "scan", "freq", freq,
                                    "ssid", self._ssid], capture_stdout=True, check=False)
        if self._ssid.encode() in r.stdout:
            break
        await trio.sleep(.3)
    else:
        print("[ldn_brcm] LDN AP not found by scan, connecting anyway",
              file=sys.stderr, flush=True)
    try:
        async with self._connect_network():
            # brcmfmac blocks the data port until authorized (normally via a 4-way
            # handshake LDN never does), which drops our pre-auth 0x88B7 control frames.
            # Authorize the port now so the LDN handshake frames can flow.
            try:
                await self.set_authorized()
                print("[ldn_brcm] port authorized early", file=sys.stderr, flush=True)
            except Exception as e:
                print("[ldn_brcm] early authorize failed:", repr(e), file=sys.stderr, flush=True)
            async with util.background_task(self._process_messages):
                async with util.background_task(self._recv_packets):
                    await self._register_frame(wlan.IEEE80211_STYPE_ACTION)
                    yield
    finally:
        self._pkt.close()


wlan.Station.__init__ = _init
wlan.Station.send_custom_frame = _send_custom_frame
wlan.Station._recv_packets = _recv_packets
wlan.Station.connect = _connect


# brcmfmac in station mode does not pass the host's advertisement action frames up, and those are
# where STANetwork learns our IP. Without them: LDN hands out the lowest free slot, and the IP follows
# from it (169.254.<network>.<slot+1>). shortcut: guesses the slot, wrong if two consoles join at once.
import ldn as _ldn
_orig_init_net = _ldn.STANetwork._initialize_network


async def _initialize_network(self):
    try:
        return await _orig_init_net(self)
    except ConnectionError:
        pass
    ps = self._network.participants
    slot = next(i for i in range(1, self._network.max_participants or 8)
                if i >= len(ps) or not ps[i].connected)
    self._network_id = int(ps[0].ip_address.split(".")[2])
    self._participant_id = slot
    self.ip_guess = "169.254.%d.%d" % (self._network_id, slot + 1)
    print("[ldn_brcm] no advertisement seen: taking slot %d, ip %s" % (slot, self.ip_guess),
          file=sys.stderr, flush=True)
    await self._interface.add_address(self.ip_guess, "169.254.%d.255" % self._network_id)
    for p in ps:
        if p.connected:
            await self._interface.add_neighbor(p.ip_address, p.mac_address)

_ldn.STANetwork._initialize_network = _initialize_network
