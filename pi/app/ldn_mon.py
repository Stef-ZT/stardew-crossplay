"""
Monitor-mode LDN station for brcmfmac + nexmon (Pi 3B built-in Wi-Fi).

The Pi's Wi-Fi is FullMAC: its firmware builds association/mgmt frames itself, so
kinnay's ldn station path (nl80211 CONNECT + control-port) can't carry LDN's frames.
nexmon gives raw monitor-mode TX/RX, so here we run the whole 802.11 station in
software (open auth -> assoc -> CCMP data frames), mirroring the library's MonitorAP,
and drive LDN's own STANetwork logic on top via the same interface surface it expects.
"""
from __future__ import annotations
import contextlib, struct, secrets
import trio
from ldn import wlan, util, streams
from ldn.wlan import (MACAddress, MACHeader, AuthenticationFrame, AssociationRequest,
                      AssociationResponse, DeauthenticationFrame, DisassociationFrame,
                      DataFrame, SNAPHeader, EthernetFrame, RSNElement,
                      WLAN_CIPHER_SUITE_CCMP, WLAN_AKM_SUITE_PSK, WLAN_EID_RSN)
import ldn

# nexmon delivers captured frames with the 802.11 FCS still attached and sets the
# radiotap FCS-present flag (0x10). The library doesn't strip it, so element parsing
# reads 4 bytes past the end ("Buffer overflow") and every mgmt frame is dropped.
_orig_rt_decode = wlan.RadiotapFrame.decode
def _rt_decode_stripfcs(self, data):
    _orig_rt_decode(self, data)
    if self.flags is not None and (self.flags & 0x10) and len(self.data) >= 4:
        self.data = self.data[:-4]
wlan.RadiotapFrame.decode = _rt_decode_stripfcs

WLAN_AUTH_OPEN = 0
WLAN_STATUS_SUCCESS = 0
IEEE80211_STYPE_AUTH = 11
IEEE80211_STYPE_ASSOC_RESP = 1
WLAN_EID_SSID = 0
WLAN_EID_SUPP_RATES = 1
WLAN_EID_DS_PARAMS = 3


class MonitorStation:
    """A software 802.11 station over a single monitor interface. Surface matches
    what ldn.STANetwork calls on its interface."""

    def __init__(self, monitor: wlan.Monitor, bssid: MACAddress, ssid: bytes,
                 channel: int, key: bytes | None, assoc_elements: dict[int, bytes],
                 sta_mac: MACAddress | None = None):
        self._mon = monitor
        # monitor ifaces have an all-zero addr; use a real MAC so the host answers us
        # and the firmware auto-ACKs unicast addressed to it.
        self._mac = sta_mac or monitor.address()
        self._bssid = bssid
        self._ssid = ssid
        self._channel = channel
        self._key = key
        self._assoc_elements = assoc_elements
        self._seq = 0
        self._tx_pn = 0
        self._events = ldn.queue.create()
        self._data_frames = ldn.queue.create()
        self._ip = None
        self._broadcast = None
        self.rx_data = 0
        self.rx_oui = 0
        self._tap = None

    def address(self) -> MACAddress:
        return self._mac

    def broadcast_address(self) -> str:
        return self._broadcast or "169.254.255.255"

    async def _send_mgmt(self, frame) -> None:
        self._seq = (self._seq + 1) & 0xFFF
        frame.sequence_id = self._seq
        await self._mon.send_frame(frame)

    # ---- 802.11 join ----
    async def join(self) -> None:
        await self._mon.set_channel(self._channel)
        self._mon.set_filter(None)
        await self._open_auth()
        await self._associate()

    async def _open_auth(self) -> None:
        for attempt in range(8):
            f = AuthenticationFrame()
            f.source = self.address(); f.target = self._bssid; f.bssid = self._bssid
            f.algorithm = WLAN_AUTH_OPEN; f.sequence = 1; f.status_code = 0
            await self._send_mgmt(f)
            with trio.move_on_after(0.4):
                while True:
                    fr = await self._mon.recv_frame(mgmt_subtype_filter=[IEEE80211_STYPE_AUTH])
                    if fr.source == self._bssid and fr.target == self.address():
                        if fr.sequence == 2 and fr.status_code == 0:
                            return
                        raise ConnectionError(f"open auth rejected status {fr.status_code}")
        raise ConnectionError("open auth timeout")

    async def _associate(self) -> None:
        for attempt in range(8):
            f = AssociationRequest()
            f.source = self.address(); f.target = self._bssid
            # ESS + short-slot; set Privacy (0x10) when the network is encrypted (RSNA)
            f.capability_information = 0x0031 if self._key else 0x0021
            f.listen_interval = 10
            f.elements = dict(self._assoc_elements)
            f.elements[WLAN_EID_SSID] = self._ssid
            if self._key:
                # the station advertises ITS chosen cipher (CCMP/PSK), not the AP's full RSN
                rsn = RSNElement(group_cipher_suite=WLAN_CIPHER_SUITE_CCMP,
                                 pairwise_cipher_suites=[WLAN_CIPHER_SUITE_CCMP],
                                 akm_suites=[WLAN_AKM_SUITE_PSK], capabilities=12)
                f.elements[WLAN_EID_RSN] = rsn.encode()
            else:
                f.elements.pop(WLAN_EID_RSN, None)
            await self._send_mgmt(f)
            with trio.move_on_after(0.5):
                while True:
                    fr = await self._mon.recv_frame(
                        mgmt_subtype_filter=[IEEE80211_STYPE_ASSOC_RESP, 12, 10])
                    if isinstance(fr, AssociationResponse) and fr.source == self._bssid \
                       and fr.target == self.address():
                        if fr.status_code == 0:
                            self._aid = fr.aid
                            return
                        raise ConnectionError(f"assoc rejected status {fr.status_code}")
                    if isinstance(fr, DeauthenticationFrame) and fr.source == self._bssid:
                        raise ConnectionError(f"deauth during assoc reason {fr.reason}")
        raise ConnectionError("assoc timeout")

    # ---- surface used by STANetwork ----
    async def next_event(self):
        return await self._events.get()

    async def send_custom_frame(self, addr: MACAddress, frame: bytes) -> None:
        """Send an LDN control-port (0x88B7) frame as a station data frame."""
        snap = SNAPHeader(); snap.oui = 0; snap.protocol = wlan.ETH_P_OUI; snap.payload = frame
        d = DataFrame()
        d.target = self._bssid      # addr1 = BSSID (toDS)
        d.source = self.address()   # addr2 = SA
        d.bssid = addr              # addr3 = DA (the host)
        d.tods = True
        d.payload = snap.encode()
        if self._key:
            self._tx_pn += 1
            d.encrypt(self._key, self._tx_pn, 0)
        await self._send_data(d)

    async def _send_data(self, d: DataFrame) -> None:
        self._seq = (self._seq + 1) & 0xFFF
        d.sequence_id = self._seq
        await self._mon.send_frame(d)

    async def send_data(self, frame: EthernetFrame) -> None:
        """Send an inner ethernet/IP frame (LDN game traffic) as a station data frame."""
        snap = SNAPHeader(); snap.oui = 0; snap.protocol = frame.protocol; snap.payload = frame.payload
        d = DataFrame()
        d.target = self._bssid; d.source = self.address(); d.bssid = frame.target
        d.tods = True; d.payload = snap.encode()
        if self._key:
            self._tx_pn += 1
            d.encrypt(self._key, self._tx_pn, 0)
        await self._send_data(d)

    async def receive_data(self) -> EthernetFrame:
        return await self._data_frames.get()

    async def set_authorized(self) -> None:
        pass

    def attach_tap(self, tap) -> None:
        self._tap = tap

    async def add_address(self, local: str, broadcast: str, prefix: int = 24) -> None:
        self._ip = local; self._broadcast = broadcast
        if self._tap is not None:
            await self._tap.add_address(local, broadcast, prefix)

    async def add_neighbor(self, ip, mac) -> None:
        if self._tap is not None:
            await self._tap.add_neighbor(ip, mac)

    async def remove_neighbor(self, ip, mac) -> None:
        if self._tap is not None:
            await self._tap.remove_neighbor(ip, mac)

    async def _register_frame(self, *a, **k) -> None:
        pass

    async def process_messages(self) -> None:
        """Background: decrypt incoming data frames, route 0x88B7 to LDN, log the rest."""
        while True:
            try:
                fr = await self._mon.recv_frame(mgmt_subtype_filter=None)
            except Exception:
                continue
            if isinstance(fr, DeauthenticationFrame) and fr.source == self._bssid:
                await self._events.put(wlan.DisassociationEvent(fr.source))
                continue
            if not isinstance(fr, DataFrame):
                continue
            if fr.source != self._bssid:
                continue
            self.rx_data += 1
            try:
                if fr.protected:
                    if not self._key:
                        continue
                    fr.decrypt(self._key)
                snap = SNAPHeader(); snap.decode(fr.payload)
            except Exception as e:
                continue
            if snap.protocol == wlan.ETH_P_OUI:
                self.rx_oui += 1
                import sys
                print(f"[ldn_mon] <- 0x88B7 data frame #{self.rx_oui} len {len(snap.payload)}",
                      file=sys.stderr, flush=True)
                await self._events.put(wlan.CustomFrameEvent(fr.source, snap.payload))
            else:
                eth = EthernetFrame()
                eth.target = fr.target; eth.source = fr.source
                eth.protocol = snap.protocol; eth.payload = snap.payload
                await self._data_frames.put(eth)


async def capture_assoc_elements(mon: wlan.Monitor, bssid: MACAddress, timeout=8.0):
    """Read the host's beacon to copy the IEs a joining station should echo."""
    want = {WLAN_EID_SSID, WLAN_EID_SUPP_RATES, WLAN_EID_DS_PARAMS, 50, 48, 0xDD, 45, 61}
    with trio.move_on_after(timeout):
        while True:
            try:
                rt = await mon.recv()
            except Exception:
                continue
            h = MACHeader()
            try:
                h.decode(rt.data)
            except Exception:
                continue
            if h.type != 0 or h.subtype not in (8, 5) or h.address2 != bssid:
                continue
            off = 24 + (12 if h.subtype == 8 else 12)
            try:
                from ldn.wlan import decode_elements
                els = decode_elements(rt.data[off:])
            except Exception:
                continue
            return els
    return {}
