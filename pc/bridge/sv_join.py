#!/usr/bin/env python3
"""Stardew (Switch) <-> PC Pia peer over ldn_mitm. Pia header version 16:
Net (proto 1), RTT (3), Reliable (10), Broadcast Reliable (11), Session (13).

  python sv_join.py --host                 PC hosts a farm; the Switch joins it (Co-op > Join).
                                           Logs the Switch's Session join and saves its protocol list,
                                           app version and token to sv_params.json.
  python sv_join.py --host --bridge        same, and connects the Switch to the farm the PC game hosts
                                           (Stardew Crossplay mod; load the farm via Co-op > Host first).
  python sv_join.py --join <SWITCH_IP>     PC joins the Switch's farm (Switch hosts co-op).
                                           Uses sv_params.json if present (run --host first).
  python sv_join.py --ps4host --bridge     a PS4 (svbridge GoldHEN plugin) hosts: the PC game joins it through
                                           the hub; also lists Switch farms for the mod (switch_farms.txt).
                                           The Stardew Crossplay mod runs this at the title screen.

With --capture every datagram goes to sv_capture_<mode>_<time>.jsonl next to this script; --log FILE
sends all output to FILE (the Stardew Crossplay mod starts the bridge that way).
Needs: pip install cryptography zstandard
"""
import sys, os, socket, select, time, json, argparse, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pia_crypto as pc
import pia_tap
from pia import pia_connect as pcn, reliable, ldn_mitm

PIA_PORT = 12345
PARAMS = os.path.join(HERE, "sv_params.json")
TEMPLATE = os.path.join(HERE, "advert_template.bin")   # a real Stardew ScanResp NetworkInfo (0x480)
QUIET = {3, 10}   # RTT and game frames: capture file only, not the console
CAPTURE = False   # --capture: every datagram to sv_capture_*.jsonl, every message to sv_msgs_*/
NAMES = {1: "net", 3: "rtt", 10: "reliable", 11: "bcast-reliable", 13: "session"}
# Stardew multiplayer message ids (PC Multiplayer.cs, 1.6; best-effort names for the log).
MSG_NAMES = {0: "farmerDelta", 1: "serverIntroduction", 2: "playerIntroduction", 3: "locationIntroduction",
             4: "forceEvent", 5: "warpFarmer", 6: "locationDelta", 7: "locationSprites", 8: "characterWarp",
             9: "availableFarmhands", 10: "chatMessage", 11: "connectionMessage", 12: "worldDelta",
             13: "teamDelta", 14: "newDaySync", 15: "chatInfoMessage", 16: "userNameUpdate",
             19: "disconnecting", 30: "startNewDaySync", 31: "readySync", 127: "compressed"}


class GameStream:
    """Protocol 10 (Reliable) from one peer: in-order delivery, Stardew message reassembly, acks.
    Each frame's first byte is 1 on a message's last fragment (seen: 18 x 00 then 01)."""

    def __init__(self, mode):
        # One window both ways: recv_next for the Switch's frames, out_seq/unacked for ours.
        # The Switch acks in batches 30-90 ms apart: RTO = base + 2*median + 4*MAD keeps resends for real losses.
        self.link = reliable.ReliableLink(start=0xFFF0, rto_bootstrap_ms=150, rto_ceil_ms=600,
                                          rtt_jitter_k=4.0, rto_backoff=1.5, dup_nack_threshold=2)
        self.pending = []          # (flagsA, inner) not yet in flight
        self.sent_any = False
        self.partial = bytearray()
        self.n = 0
        self.dir = os.path.join(HERE, "sv_msgs_%s_%s" % (mode, time.strftime("%Y%m%d_%H%M%S")))
        self.last_ack = 0.0
        self.ack_pending = False
        self.started = False       # delivered anything yet (an INIT frame may move the stream start until then)

    def on_frame(self, payload):
        """-> list of complete Stardew messages."""
        rl = reliable.parse_reliable(payload)
        if rl is None:
            return []
        if rl.flagsA == reliable.FLAGSA_CTRL:   # the peer acking our stream
            ack_id, mask = reliable.parse_bulk_ack(rl.payload)
            self.link.on_ack(ack_id, mask, int(time.monotonic() * 1000))
            return []
        out = []
        self.ack_pending = True
        if rl.flagsA == reliable.FLAGSA_INIT and not self.started and rl.seq != self.link.recv_next:
            # A Switch that knew this station before (same radio MAC) opens its stream where the old one ended
            # (seen: 0x0111), not at 0xFFF0: start there, keep what already arrived after it.
            log("  the peer opens its game stream at seq %#06x" % rl.seq)
            self.link.recv_next = rl.seq
            self.link.recv_buf = {k: v for k, v in self.link.recv_buf.items() if not reliable._seq_lt(k, rl.seq)}
        for chunk in self.link.on_data(rl.seq, rl.payload):
            self.started = True
            self.partial += chunk[1:]
            if chunk[:1] == b"\x01":
                out.append(bytes(self.partial)); self.partial.clear()
        for m in out:
            self.n += 1
            if CAPTURE:
                os.makedirs(self.dir, exist_ok=True)
                open(os.path.join(self.dir, "%04d_type%d.bin" % (self.n, m[0])), "wb").write(m)
            fid = int.from_bytes(m[1:9], "little") if len(m) >= 9 else 0
            log("  *** STARDEW MESSAGE #%d: type %d (%s) farmer %#x, %d bytes"
                % (self.n, m[0], MSG_NAMES.get(m[0], "?"), fid, len(m)))
        return out

    FRAG = 1199   # the Switch's frames carry 1200 bytes: a last-fragment flag byte + 1199

    def send_message(self, msg):
        """Queue one Stardew message (OutgoingMessage.Write bytes) as flagged fragments."""
        chunks = [msg[i:i + self.FRAG] for i in range(0, len(msg), self.FRAG)] or [b""]
        for i, c in enumerate(chunks):
            flags = reliable.FLAGSA_DATA if self.sent_any else reliable.FLAGSA_INIT   # first frame opens the stream
            self.sent_any = True
            self.pending.append((flags, (b"\x01" if i == len(chunks) - 1 else b"\x00") + c))
        log("  >>> PC MESSAGE type %d (%s), %d bytes, %d fragment(s)"
            % (msg[0], MSG_NAMES.get(msg[0], "?"), len(msg), len(chunks)))

    def due_items(self, limit=64):
        """Retransmits that are due, then new frames while fewer than `limit` are in flight."""
        now = int(time.monotonic() * 1000)
        out = []
        for seq, flags, inner in self.link.due_retransmits(now):
            out.append((10, reliable.build_reliable(seq, self.link.send_low(), inner, flagsA=flags), 0x20))
        while self.pending and self.link.outstanding() < limit:
            flags, inner = self.pending.pop(0)
            seq = self.link.queue(inner, flags, now)
            out.append((10, reliable.build_reliable(seq, self.link.send_low(), inner, flagsA=flags), None))
        return out

    def ack_due(self, now):
        """Ack received data within 10 ms, also when no more data follows (a missed ack made the
        Switch resend after ~210 ms and hold back new frames)."""
        if not self.ack_pending or now - self.last_ack < 0.01:
            return False
        self.ack_pending, self.last_ack = False, now
        return True

    def ack_item(self):
        """(proto, payload, msgflags) of a pure cumulative ack, the form version-16 peers send."""
        body = reliable.build_reliable(0xFFF0, self.link.send_low(), self.link.ack_payload(),
                                       flagsA=reliable.FLAGSA_CTRL)
        return (10, body, 0x40)


# Generic version-16 join values: the fallback until --host has learned Stardew's own.
V16_PROTOCOLS = [(1, 0), (3, 5), (5, 1), (6, 0), (9, 1), (10, 3), (11, 4), (12, 4), (13, 7), (15, 0)]


def log(s):
    print("%s %s" % (time.strftime("%H:%M:%S"), s), flush=True)


def ldn_mac(ip):
    """ldn_mitm's node MAC: 02 00 + the IPv4 bytes reversed (the Switch's Net 0x11 derives its
    constant id from exactly this, see tools/tests/bridge_selftest.py)."""
    return b"\x02\x00" + bytes(reversed(socket.inet_aton(ip)))


class Capture:
    def __init__(self, mode):
        self.f = None
        if not CAPTURE:
            return
        self.path = os.path.join(HERE, "sv_capture_%s_%s.jsonl" % (mode, time.strftime("%Y%m%d_%H%M%S")))
        self.f = open(self.path, "w")
        log("capture -> %s" % self.path)

    def __call__(self, **row):
        if self.f is None:
            return
        row["t"] = round(time.time(), 4)
        self.f.write(json.dumps(row) + "\n"); self.f.flush()


class PiaLink:
    """Encrypt/decrypt and frame one version-16 Pia conversation ."""

    def __init__(self, sock, ssid, our_ip, record):
        self.sock, self.our_ip, self.record = sock, our_ip, record
        self.pia = pc.PiaCrypto(ssid)
        self.network_id = zlib.crc32(bytes(ssid)[1:16]) & 0xFFFFFFFF
        self.nonce = int.from_bytes(os.urandom(8), "big")   # per-station counter, +1 per packet
        self.pktid = {}
        self.counts = {}

    def send(self, items, to_ip, *, dst, src, compress=False, footer_var=None,
             establishing=False, pktid=None, note=""):
        body = b"".join(reliable.build_message(p, payload, mf) for p, payload, mf in items)
        if compress:
            body = pc.compress(body)
        footer = 0
        if footer_var is not None:
            body += (footer_var & 0xFFFF).to_bytes(2, "big"); footer = 2
        pad = (-len(body)) % 16
        if pktid is None:   # one counter for the mesh address 0x0001, one for everything else
            ch = "mesh" if dst == pcn.SESSION_VAR else "host"
            pktid = self.pktid.get(ch, 1)
            self.pktid[ch] = pktid + 1 if pktid < 0xFFFF else 1
        hdr = pc.PiaHeader(dst=dst, src=src, pktid=pktid, nonce8=self.nonce.to_bytes(8, "big"),
                           flags=(pad << 4) | (1 if compress else 0) | (2 if establishing else 0),
                           footer=footer)
        self.nonce = (self.nonce + 1) & 0xFFFFFFFFFFFFFFFF
        dg = self.pia.encrypt(body + b"\xff" * pad, self.our_ip, hdr)
        try:
            self.sock.sendto(dg, (to_ip, PIA_PORT))
        except BlockingIOError:   # send buffer full (big farm bursts): count it as lost, reliable frames get resent
            log("  (send buffer full, datagram dropped; resend will cover it)")
            return
        self.record(rec="tx", to=to_ip, dst=dst, src=src, note=note,
                    msgs=[dict(proto=p, payload=bytes(x).hex()) for p, x, _ in items])
        if items[0][0] in QUIET:
            return
        log("  -> %-14s dst=%#06x %s" % ("+".join(NAMES.get(p, hex(p)) for p, _, _ in items), dst, note))

    def decode(self, dg, src_ip):
        """-> (header, [Message]) or (header|None, why)."""
        if dg[:4] != pc.PIA_MAGIC:
            return None, "not Pia"
        hdr = pc.PiaHeader.unpack(dg)
        pt = self.pia.decrypt(dg, src_ip)
        if pt is None:
            return hdr, "AES-GCM auth failed"
        pad = hdr.flags >> 4
        if pad:
            pt = pt[:-pad]
        if hdr.footer:
            pt = pt[:-hdr.footer]
        if hdr.flags & 1:
            # Padding is already cut by count: no rstrip(0xFF) here, a frame may end in 0xFF
            # (that truncation dropped one Switch datagram forever and stalled the day change).
            if pt[:4] != pc.ZSTD_MAGIC:
                return hdr, "zstd flag set but no zstd frame"
            try:
                pt = pc._zstd_decompress(pt)
            except Exception as e:
                return hdr, "zstd failed: %s" % e
        msgs, used = reliable.parse_messages(pt)
        if not msgs or used != len(pt):
            return hdr, "tiling stopped at %d/%d" % (used, len(pt))
        return hdr, msgs

    def receive(self, dg, src_ip):
        hdr, msgs = self.decode(dg, src_ip)
        row = dict(rec="rx", frm=src_ip, data=dg.hex())
        if hdr is not None:
            row["header"] = dict(flags=hdr.flags, dst=hdr.dst, src=hdr.src, pktid=hdr.pktid, footer=hdr.footer)
        if isinstance(msgs, str):
            row["why"] = msgs; self.record(**row)
            log("  <- %d bytes from %s: %s" % (len(dg), src_ip, msgs))
            return hdr, []
        row["msgs"] = [dict(proto=m.proto, msgflags=m.msgflags, payload=m.payload.hex()) for m in msgs]
        self.record(**row)
        for m in msgs:
            self.counts[m.proto] = self.counts.get(m.proto, 0) + 1
            if m.proto in QUIET:
                continue
            log("  <- %-14s src=%#06x dst=%#06x %3dB %s" % (NAMES.get(m.proto, "proto %d" % m.proto),
                hdr.src, hdr.dst, len(m.payload), m.payload[:24].hex(" ")))
        return hdr, msgs


def udp_socket(bind_ip="0.0.0.0"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)   # Windows default overflows on a 64-frame window
    s.bind((bind_ip, PIA_PORT))
    s.setblocking(False)
    return s


def load_params():
    if os.path.exists(PARAMS):
        p = json.load(open(PARAMS))
        log("using learned join values from sv_params.json: %d protocols, app_ver %s"
            % (len(p["protocols"]), p["app_ver"]))
        return [tuple(x) for x in p["protocols"]], bytes.fromhex(p["app_ver"]), bytes.fromhex(p["token"])
    log("no sv_params.json yet: using generic join values (run --host once to learn Stardew's)")
    return V16_PROTOCOLS, bytes.fromhex("0006"), bytes.fromhex("06")


# ------------------------------------------------------------------ join: Switch hosts, PC joins
def wait_for_game(port):
    """--bridge: the SMAPI mod connects here when the player types 'switch' in Join LAN Game."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(1)
    log("waiting for the PC game on 127.0.0.1:%d: Co-op > Join LAN Game > type 'switch'" % port)
    game_sock, _ = srv.accept(); srv.close()
    game_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # no 40-200 ms Nagle hold
    game_sock.setblocking(False)
    log("the PC game connected; joining the Switch")
    return game_sock


def frame_out(sock, msg):
    sock.setblocking(True)
    sock.sendall(len(msg).to_bytes(4, "little") + msg)
    sock.setblocking(False)


RF_JOIN_PORT = 24646                       # rf_join.py on the Pi: the PC's game frames for a Switch farm on the air


def find_switch(timeout=15):
    """A Switch hosting co-op under ldn_mitm answers an ldn_mitm Scan broadcast on port 11452."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("0.0.0.0", 0))
    targets = {"255.255.255.255"}
    try:
        targets.add(".".join(pia_tap.local_ip_for("192.168.0.1").split(".")[:3] + ["255"]))
    except OSError:
        pass
    log("looking for a Switch hosting co-op on the network ...")
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        for t in targets:
            try:
                s.sendto(ldn_mitm.build(ldn_mitm.SCAN), (t, ldn_mitm.PORT))
            except OSError:
                pass
        stop = time.monotonic() + 1
        while time.monotonic() < stop:
            if not select.select([s], [], [], 0.1)[0]:
                continue
            pkt, frm = s.recvfrom(4096)
            if len(pkt) >= 12 and int.from_bytes(pkt[:4], "little") == ldn_mitm.MAGIC and pkt[4] == ldn_mitm.SCAN_RESP:
                log("found the Switch at %s" % frm[0])
                return frm[0]
    return None


def pipe(a, b):
    """The Pi's radio (rf_join.py) runs the Pia join itself: just carry the game's frames both ways."""
    a.setblocking(True); b.setblocking(True)
    while True:
        for s in select.select([a, b], [], [])[0]:
            try:
                chunk = s.recv(65536)
            except OSError:
                chunk = b""
            if not chunk:
                log("the %s closed the connection" % ("PC game" if s is a else "Pi"))
                return
            (b if s is a else a).sendall(chunk)


def run_join(host_ip, seconds, bridge_port=None, ssid=None, our_mac=None, game_sock=None, stop=None,
             bind_ip="0.0.0.0", name="PC"):
    """ssid/our_mac given (rf_join.py on the Pi): seat straight away over the radio, no ldn_mitm relay."""
    rec = Capture("join")
    protocols, app_ver, token = load_params()
    if game_sock is None and bridge_port:
        game_sock = wait_for_game(bridge_port)
    if host_ip == "auto":
        host_ip = find_switch()
        if host_ip is None:
            log("no Switch answered: open the farm to co-op on the Switch (ldn_mitm on), same network")
            return
    if ssid is None and game_sock is not None:
        try:
            pi = socket.create_connection((host_ip, RF_JOIN_PORT), timeout=1.5)
        except OSError:
            pi = None
        if pi is not None:
            log("%s is a Pi radio bridge: it joins the Switch over the air" % host_ip)
            pi.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return pipe(game_sock, pi)
    me = pia_tap.local_ip_for(host_ip)
    # Fresh id per run: a host refuses an id it still holds from an earlier run (seen: result 0x0e).
    our_mac, our_var = our_mac or ldn_mac(me), int.from_bytes(os.urandom(2), "big") % 0xFFF0 + 2
    log("joining %s as node %r (%s)" % (host_ip, name, me))
    tcp = None
    if ssid is None:
        tcp = socket.create_connection((host_ip, pia_tap.RELAY_PORT), timeout=10)
        tcp.sendall(pia_tap.build_connect(me, name, 1))
        tcp.setblocking(False)
    udp = udp_socket(bind_ip)   # the Pi (rf_pia) binds its LAN ip: its radio Pia host holds 0.0.0.0

    class Joiner(pcn.ConnectionManager):
        def on_message(self, proto, payload, tick=None):
            # Every connection status is answered, also once seated: when another guest joins, the host
            # waits for each station's 0x12 before letting the newcomer in (0x11 -> 0x12).
            if proto == pcn.PROTO_NET and payload[1:2] == b"\x11" and self.state != pcn.ST_NET:
                req = pcn.parse_net_conn_request(payload)
                self._q(pcn.PROTO_NET, pcn.build_net_response(req[2] if req else 2), 0, 0, False, False, True, pktid=0)
                return
            super().on_message(proto, payload, tick)

        def _join(self):
            return pcn.build_session_join(
                pcn.ldn_constant_id(self.our_mac)[:6], self.our_var.to_bytes(2, "big"), self.our_ip,
                self.host_mac, (self.host_var or 0).to_bytes(2, "big"), " ", self.random4,
                player_id=self.player_id, app_ver=app_ver, protocols=protocols, token=token)

    game = GameStream("join")
    st = {"link": None, "conn": None}
    t0 = time.monotonic()
    if ssid is not None:
        st["link"] = PiaLink(udp, ssid, me, rec)
        st["conn"] = Joiner(our_mac, b"\0" * 6, me, host_ip, our_var=our_var,
                            random4=os.urandom(4), log=log, join_repeat_ticks=30)

    def loop():
        link, conn = st["link"], st["conn"]
        buf = gbuf = b""
        while time.monotonic() - t0 < seconds and not (stop and stop.is_set()):
            r, _, _ = select.select([x for x in (tcp, udp, game_sock) if x is not None], [], [], 0.01)
            if game_sock is not None and game_sock in r:
                try:
                    chunk = game_sock.recv(65536)
                except BlockingIOError:
                    chunk = None
                if chunk == b"":
                    log("the PC game closed the bridge connection"); break
                gbuf += chunk or b""
                while len(gbuf) >= 4 and len(gbuf) >= 4 + int.from_bytes(gbuf[:4], "little"):
                    n = int.from_bytes(gbuf[:4], "little")
                    game.send_message(gbuf[4:4 + n]); gbuf = gbuf[4 + n:]
            if conn is not None and conn.host_var:
                if game.ack_due(time.monotonic()):
                    link.send([game.ack_item()], host_ip, dst=conn.host_var, src=our_var,
                              footer_var=conn.host_var, note="reliable ack next=%#06x" % game.link.recv_next)
                for item in game.due_items():
                    link.send([item], host_ip, dst=conn.host_var, src=our_var, footer_var=conn.host_var,
                              note="game frame seq=%#06x%s" % (int.from_bytes(item[1][3:5], "big"),
                                                               " (resend)" if item[2] else ""))
            if tcp is not None and tcp in r:
                try:
                    chunk = tcp.recv(65536)
                except BlockingIOError:
                    chunk = None
                if chunk == b"":
                    log("relay closed the connection (Switch left co-op hosting?)"); break
                buf += chunk or b""
                while len(buf) >= 12 and int.from_bytes(buf[0:4], "little") == ldn_mitm.MAGIC:
                    ln = int.from_bytes(buf[6:8], "little")
                    if len(buf) < 12 + ln:
                        break
                    t, comp, body, buf = buf[4], buf[5], buf[12:12 + ln], buf[12 + ln:]
                    if comp:
                        body = pia_tap.expand_rle(body)
                    if t == ldn_mitm.SYNC_NETWORK and len(body) >= 0x20:
                        ssid = body[0x10:0x20]
                        if link is None or link.pia.ssid != ssid:
                            log("SyncNetwork: ssid=%s players=%d" % (ssid.hex(), body[103]))
                            rec(rec="seat", ssid=ssid.hex(), network_info=body.hex())
                            link = PiaLink(udp, ssid, me, rec)
                            conn = Joiner(our_mac, b"\0" * 6, me, host_ip, our_var=our_var,
                                          random4=os.urandom(4), log=log, join_repeat_ticks=30)
                            st.update(link=link, conn=conn)
            tick = int((time.monotonic() - t0) * 59.727)
            if conn is not None:
                conn.maybe_originate_rtt(tick)
                conn.maybe_repeat_join(tick)
            if udp in r:
                try:
                    dg, addr = udp.recvfrom(65535)
                except (BlockingIOError, ConnectionResetError):
                    dg = None
                if dg and addr[0] != me and link is not None:
                    hdr, msgs = link.receive(dg, addr[0])
                    if hdr is not None and hdr.footer == 2 and hdr.dst not in (0, pcn.SESSION_VAR, 0xFFFF):
                        conn.learn_ids(hdr.dst, hdr.src)
                    for m in msgs:
                        if m.proto == pcn.PROTO_SESSION and m.payload[:1] == b"\x05" and len(m.payload) >= 3:
                            seq = int.from_bytes(m.payload[1:3], "big")
                            ack = (b"\x06" + pcn.ldn_constant_id(our_mac) + seq.to_bytes(4, "big") + b"\x00\x01")
                            link.send([(pcn.PROTO_SESSION, ack, None)], host_ip, dst=conn.host_var or 0,
                                      src=our_var, footer_var=conn.host_var or 0, note="update-session ack %d" % seq)
                        elif m.proto == pcn.PROTO_SESSION and m.payload[:1] == b"\x02" and len(m.payload) > 3:
                            result = m.payload[3]
                            log("  *** join response: %s" % ("ACCEPTED" if result == 1 else
                                "REFUSED, result %#04x (close and reopen co-op on the Switch, then retry)" % result))
                        elif m.proto == pcn.PROTO_SESSION:
                            log("  *** Session type %d from the host: %s" % (m.payload[0], m.payload[:40].hex(" ")))
                        elif m.proto == 10:
                            for msg in game.on_frame(m.payload):
                                if game_sock is not None:
                                    frame_out(game_sock, msg)
                        elif m.proto == 11:
                            log("  *** proto 11 (%d bytes)" % len(m.payload))
                        prev = conn.state
                        conn.on_message(m.proto, m.payload, tick)
                        if conn.state != prev:
                            log("*** joiner state %s -> %s" % (prev, conn.state))
            if conn is not None:
                for e in conn.drain():
                    if e["proto"] == pcn.PROTO_SESSION and e["payload"][:1] == b"\x06":
                        continue   # the Pia 6.39 finalize; v16 wants the 15-byte ack sent above
                    link.send([(e["proto"], e["payload"], None)], host_ip, dst=e["dst"], src=e["src"],
                              compress=e["compress"], establishing=e["establishing"], pktid=e.get("pktid"),
                              footer_var=(e.get("footer_var") if e.get("footer_var") is not None
                                          else (e["dst"] if e["footer"] else None)))
        if link:
            log("protocols seen: %s; joiner state %s" % (link.counts, conn.state))

    try:
        loop()
    except KeyboardInterrupt:
        log("Ctrl+C")
    link, conn = st["link"], st["conn"]
    if link and conn and conn.host_var:
        # Leave properly (Session type 3, re-sent every 0.5 s, four at most) so the seat is freed.
        leave = (b"\x03" + os.urandom(4) + pcn.ldn_constant_id(our_mac) + our_var.to_bytes(2, "big")
                 + b"\0" + socket.inet_aton(me) + PIA_PORT.to_bytes(2, "big"))
        for _ in range(4):
            link.send([(pcn.PROTO_SESSION, leave, None)], host_ip, dst=conn.host_var, src=our_var,
                      footer_var=conn.host_var, note="session leave request")
            end = time.monotonic() + 0.5
            while time.monotonic() < end:
                if not select.select([udp], [], [], 0.05)[0]:
                    continue
                try:
                    dg, addr = udp.recvfrom(65535)
                except (BlockingIOError, ConnectionResetError):
                    continue
                _, msgs = link.receive(dg, addr[0])
                if any(m.proto == pcn.PROTO_SESSION and m.payload[:1] == b"\x04" for m in msgs):
                    log("the Switch confirmed our leave")
                    return
        log("our leave went unanswered (reopen co-op on the Switch if the next join is refused)")


# ------------------------------------------------------------------ host: PC hosts, Switch joins
def connect_game(port):
    """--host --bridge: the SMAPI mod listens here while the PC hosts a co-op farm."""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=2)
    except OSError:
        return None
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # no 40-200 ms Nagle hold
    s.setblocking(False)
    log("connected to the PC game's farm on 127.0.0.1:%d" % port)
    return s


PS4_PORT = 24645   # the PS4 plugin (svbridge.prx) connects here; frames = int32 LE length + bytes


def ps4_beacon():
    """The PS4 plugin finds this PC by sending b'SVBP' to every address of its network (UDP PS4_PORT);
    we answer b'SVBR', so nobody has to enter an IP."""
    import threading
    def serve():
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind(("0.0.0.0", PS4_PORT))
        except OSError as e:
            log("PS4: can't answer PS4 probes on UDP %d (%s)" % (PS4_PORT, e)); return
        while True:
            try:
                d, frm = u.recvfrom(64)
                if d == b"SVBP":
                    u.sendto(b"SVBR", frm)
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()


def ps4_relay(bridge_port):
    """PS4 guest: the GoldHEN plugin fakes PSN on the PS4 and sends the game's messages here, framed
    like the mod's bridge port, so frames pass through unchanged. Control frames start with 0xFF:
    0xFF'LOBBY' -> we answer 0xFF'LOBBY\n' + lobby.txt; 0xFF'JOIN' -> open the farm connection."""
    import threading
    def serve():
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("0.0.0.0", PS4_PORT)); srv.listen(8)
        except OSError as e:
            log("PS4: can't listen on port %d (%s)" % (PS4_PORT, e)); return
        log("PS4: waiting for the PS4 plugin on port %d" % PS4_PORT)
        while True:   # one thread per guest: the PS4 and every Pi radio console (Stardew Pi rf_pia.py)
            threading.Thread(target=guest, args=srv.accept(), daemon=True).start()

    def guest(ps4, frm):
        ps4.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        log("guest connected from %s" % frm[0])
        who = "PS4"   # the Stardew Pi says 0xFF'PI <switch name>' first (rf_pia.py)
        game, buf = None, b""
        try:
            while True:
                r, _, _ = select.select([ps4] + ([game] if game else []), [], [], 1)
                if game in r:
                    d = game.recv(65536)
                    if not d:
                        log("%s: the PC game closed the farm connection" % who); break
                    ps4.sendall(d)                       # same framing both sides: pass through
                if ps4 in r:
                    d = ps4.recv(65536)
                    if not d:
                        log("%s left" % who); break
                    buf += d
                    while len(buf) >= 4 and len(buf) >= 4 + int.from_bytes(buf[:4], "little"):
                        n = int.from_bytes(buf[:4], "little"); f, buf = buf[4:4 + n], buf[4 + n:]
                        if f == b"\xffLOBBY":
                            try:
                                text = open(LOBBY, encoding="utf-8").read()
                            except OSError:
                                text = ""                # not hosting yet: the PS4 lists no farm
                            ps4.sendall(frame_bytes(b"\xffLOBBY\n" + text.encode("utf-8")))
                        elif f == b"\xffJOIN":
                            if game: game.close()
                            game = connect_game(bridge_port)
                            if game is None:
                                log("%s: the PC game is not hosting (Co-op > Host first)" % who); break
                            game.setblocking(True)
                            log("%s joined the farm" % who)
                        elif f[:4] == b"\xffPI ":
                            who = "Switch \"%s\" (through the Stardew Pi)" % f[4:].decode("utf-8", "replace")
                        elif f[:1] == b"\xff":
                            log("%s: unknown control frame %r" % (who, f[:16]))
                        elif game:
                            game.sendall(frame_bytes(f))
        except OSError as e:
            log("%s: connection error %s" % (who, e))
        for s_ in (ps4, game):
            if s_: s_.close()
    threading.Thread(target=serve, daemon=True).start()
    ps4_beacon()


class Ps4Hub:
    """--ps4host: the PS4 hosts. Its plugin connects to PS4_PORT and says 0xFF'HOST'; the PC game (through
    the mod on 127.0.0.1:24643) gets a slot. Switches join the PS4 directly (its plugin speaks Pia). To the PS4, frames
    carry the slot first; it hears 0xFF'GUEST+'<slot><name> / 0xFF'GUEST-'<slot>."""
    def __init__(self, pc_port):
        import threading
        self.lock = threading.Lock()
        self.ps4, self.pbuf = None, b""
        self.guests = {}          # slot -> [sock, buf, name, announced]
        self.pc_port = pc_port

    def _announce(self):
        if self.ps4 is None:
            return
        for slot, g in self.guests.items():
            if not g[3]:
                g[3] = True
                self._to_ps4(b"\xffGUEST+" + bytes([slot]) + g[2].encode()[:16])
                log("PS4 host: guest %d (%s) announced" % (slot, g[2]))

    def _to_ps4(self, f):
        try:
            self.ps4.sendall(frame_bytes(f))
        except OSError:
            pass

    def _drop(self, slot, why):
        g = self.guests.pop(slot, None)
        if g:
            log("PS4 host: guest %d (%s) left: %s" % (slot, g[2], why))
            g[0].close()
            if self.ps4 is not None and g[3]:
                self._to_ps4(b"\xffGUEST-" + bytes([slot]))

    @staticmethod
    def _frames(buf):
        out = []
        while len(buf) >= 4 and len(buf) >= 4 + int.from_bytes(buf[:4], "little"):
            n = int.from_bytes(buf[:4], "little"); out.append(buf[4:4 + n]); buf = buf[4 + n:]
        return out, buf

    def scan_switches(self, scan, seen):
        """Switch farms for the PC's Co-op list: ldn_mitm scans every 3 s, farms seen in the last 8 s
        go to switch_farms.txt (one JSON object a line)."""
        now = time.monotonic()
        if now >= self.next_scan:
            self.next_scan = now + 3
            for t in {"255.255.255.255", ".".join(pia_tap.local_ip_for("192.168.0.1").split(".")[:3] + ["255"])}:
                try:
                    scan.sendto(ldn_mitm.build(ldn_mitm.SCAN), (t, ldn_mitm.PORT))
                except OSError:
                    pass
            live = [f for f, t in seen.values() if now - t < 8]
            text = "".join(json.dumps(f) + "\n" for f in live)
            if text != self.farms_text:
                self.farms_text = text
                open(SWITCH_FARMS, "w", encoding="utf-8", newline="\n").write(text)
        while True:
            try:
                pkt, frm = scan.recvfrom(4096)
            except (BlockingIOError, ConnectionResetError, OSError):
                return
            try:
                kind, info = ldn_mitm.parse(pkt)
            except ValueError:
                continue
            if kind != ldn_mitm.SCAN_RESP or len(info) != ldn_mitm.NETWORK_INFO_SIZE:
                continue
            host = bytes(info[0x288:0x288 + min(info[0x286], 0x40)]).decode("utf-8", "replace")
            end = ldn_mitm.OFF_ADVERTISE_DATA + int.from_bytes(info[0x26a:0x26c], "little")
            kv = bytes(info[ADV_TEXT:end]).decode("utf-8", "replace").split("\n")
            values = dict(zip(kv[0::2], kv[1::2]))
            if bytes(info[116:125]) == b"PS4 Host\0" or "farmName" not in values:
                continue   # a PS4 hosting answers scans too: it reaches the list through the hub
            seen[frm[0]] = (dict(ip=frm[0], host=host, farmName=values["farmName"],
                                 farmType=values.get("farmType", "0"), date=values.get("date", "1")), now)

    def run(self):
        scan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        scan.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        scan.bind(("0.0.0.0", 0)); scan.setblocking(False)
        ps4_beacon()
        self.next_scan, self.farms_text, seen = 0.0, None, {}
        try:
            os.remove(SWITCH_FARMS)
        except OSError:
            pass
        ps4_srv = socket.socket(); ps4_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ps4_srv.bind(("0.0.0.0", PS4_PORT)); ps4_srv.listen(1)
        pc_srv = socket.socket(); pc_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        pc_srv.bind(("127.0.0.1", self.pc_port)); pc_srv.listen(2)
        log("PS4 host: waiting for the PS4 (Co-op > Host on the PS4) on port %d" % PS4_PORT)
        gone_since = None   # set when a PS4 leaves; 20 s later we quit (the mod starts a fresh bridge)
        while True:
            if gone_since is not None and time.monotonic() - gone_since > 20:
                log("PS4 host: the PS4 left 20 s ago: stopping the bridge")
                os._exit(0)
            with self.lock:
                socks = [ps4_srv, pc_srv, scan] + ([self.ps4] if self.ps4 else []) + [g[0] for g in self.guests.values()]
            r, _, _ = select.select(socks, [], [], 0.2)
            self.scan_switches(scan, seen)
            with self.lock:
                if ps4_srv in r:
                    s_, frm = ps4_srv.accept(); s_.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    if self.ps4: self.ps4.close()
                    self.ps4, self.pbuf = s_, b""
                    gone_since = None
                    for g in self.guests.values(): g[3] = False
                    log("PS4 host: the PS4 connected from %s" % frm[0])
                if pc_srv in r:
                    s_, _ = pc_srv.accept(); s_.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    slot = next(i for i in range(8) if i not in self.guests)
                    self.guests[slot] = [s_, b"", "PC", False]
                    log("PS4 host: the PC game joins")
                if self.ps4 is not None and self.ps4 in r:
                    try:
                        d = self.ps4.recv(65536)
                    except OSError:
                        d = b""
                    if not d:
                        log("PS4 host: the PS4 closed its farm: disconnecting the guests")
                        self.ps4.close(); self.ps4 = None
                        for slot in list(self.guests): self._drop(slot, "host left")
                        gone_since = time.monotonic()
                        try:
                            os.remove(LOBBY)   # the farm is gone from the PC's and the Switch's lists
                        except OSError:
                            pass
                    else:
                        fs, self.pbuf = self._frames(self.pbuf + d)
                        for f in fs:
                            if f.startswith(b"\xffLOBBYDATA\n"):
                                open(LOBBY, "w", encoding="utf-8", newline="\n").write(f[11:].decode("utf-8", "replace"))
                            elif f[:1] == b"\xff":
                                log("PS4 host: control %r" % f[:12])
                            elif f and f[0] in self.guests:
                                try:
                                    self.guests[f[0]][0].sendall(frame_bytes(f[1:]))
                                except OSError:
                                    self._drop(f[0], "send failed")
                for slot, g in list(self.guests.items()):
                    if g[0] in r:
                        try:
                            d = g[0].recv(65536)
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            d = b""
                        if not d:
                            self._drop(slot, "closed"); continue
                        fs, g[1] = self._frames(g[1] + d)
                        if self.ps4 is not None and g[3]:
                            for f in fs:
                                self._to_ps4(bytes([slot]) + f)
                self._announce()


def run_ps4host():
    """--ps4host --bridge: the PS4 hosts; the PC game (Co-op > Join, the PS4 farm) joins through the hub."""
    try:
        os.remove(LOBBY)   # the PC must not list an old farm before the PS4 sends its own
    except OSError:
        pass
    Ps4Hub(24643).run()


def frame_bytes(msg):
    return len(msg).to_bytes(4, "little") + msg


SWITCH_FARMS = os.path.join(HERE, "switch_farms.txt")   # --ps4host: Switch farms on the network, for the mod
LOBBY = os.path.join(HERE, "lobby.txt")   # written by the mod: host name, then key/value lines (setLobbyData)
ADV_TEXT = 0x2c8                           # the advert's "key\nvalue\n" text (after the 0x40 host-name field)
ADV_MAX = ldn_mitm.OFF_ADVERTISE_DATA + 0x180


def apply_lobby(info, lines):
    """Put the PC farm's host name and lobby values into the advert copied from a Switch farm
    (else the Switch lists the template's placeholder farm). protocolVersion stays the Switch's."""
    name, pairs = lines[0], dict(zip(lines[1::2], lines[2::2]))
    raw = name.encode("utf-8")[:0x40]
    info[0x286] = len(raw)                         # the length byte before the host name
    info[0x288:ADV_TEXT] = raw.ljust(0x40, b"\0")
    old = bytes(info[ADV_TEXT:ldn_mitm.OFF_ADVERTISE_DATA + int.from_bytes(info[0x26a:0x26c], "little")])
    kv = old.decode("utf-8").split("\n")
    for i in range(0, len(kv) - 1, 2):
        if kv[i] in pairs and kv[i] != "protocolVersion":
            kv[i + 1] = pairs[kv[i]].replace("\n", " ")
    text = "\n".join(kv).encode("utf-8")[:ADV_MAX - ADV_TEXT]
    info[ADV_TEXT:ADV_MAX] = text.ljust(ADV_MAX - ADV_TEXT, b"\0")
    info[0x26a:0x26c] = (ADV_TEXT + len(text) - ldn_mitm.OFF_ADVERTISE_DATA).to_bytes(2, "little")


def run_host(seconds, our_ip=None, bridge_port=None, pi_farm=None):
    """pi_farm (Stardew Pi rf_join.py): the farm is a Switch's on the air. The Pi's radio side writes its ldn_mitm
    NetworkInfo to that file while it scans; a guest that sits down here (the PS4) is handed to rf_join on
    bridge_port, which joins the Switch over the radio and carries the game messages. Pia binds the LAN IP only
    (the radio side needs port 12345 too), no PS4 'PC' role, and the Switch-learned join values are kept."""
    rec = Capture("host")
    game = GameStream("host")
    game_sock, gbuf, next_game_try = None, b"", 0.0
    info = bytearray(open(TEMPLATE, "rb").read())
    if len(info) != ldn_mitm.NETWORK_INFO_SIZE:
        sys.exit("advert_template.bin has the wrong size %d" % len(info))
    ssid = bytes(info[0x10:0x20])
    relay_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay_udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    relay_udp.bind(("0.0.0.0", ldn_mitm.PORT))
    relay_tcp = socket.socket(); relay_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    relay_tcp.bind(("0.0.0.0", ldn_mitm.PORT)); relay_tcp.listen(2)
    udp = udp_socket(our_ip or pia_tap.local_ip_for("192.168.0.1") if pi_farm else "0.0.0.0")
    log("hosting (ssid %s). On the Switch: Co-op > Join, pick the farm." % ssid.hex())
    if bridge_port and not pi_farm:
        ps4_relay(bridge_port)

    def set_host(me):
        """-> False when there is no farm to offer (pi_farm: the radio has not seen one in 15 s)."""
        mac = ldn_mac(me)
        info[0x20:0x26] = mac                                   # bssid
        info[104:108] = bytes(reversed(socket.inet_aton(me)))   # nodes[0].ip (host-order)
        info[108:114] = mac
        info[114], info[115] = 0, 1
        info[116:149] = b"PC Host".ljust(33, b"\0")
        info[103] = max(info[103], 1)
        if pi_farm:
            try:
                if time.time() - os.path.getmtime(pi_farm) > 15:
                    return False
                farm = open(pi_farm, "rb").read()
            except OSError:
                return False
            info[0x26A:0x3EC] = farm[0x26A:0x3EC]                  # the Switch farm's advert
            info[103] = farm[103]
            info[116:149] = b"Switch (Pi radio)".ljust(33, b"\0")  # not "PC Host": the PS4 plugin skips that
            return True
        try:
            apply_lobby(info, open(LOBBY, encoding="utf-8").read().split("\n"))
        except (OSError, ValueError, IndexError) as e:
            log("lobby.txt not used (%s): the Switch shows the template farm name" % e)
        return True

    guest_ip = station = link = None
    host_var = int.from_bytes(os.urandom(2), "big") % 0xFFF0 + 2
    join = guest_var = None
    next_net = next_update = 0.0
    update_acked = set()
    tcpbuf = b""
    t0 = time.monotonic()
    def to_guest(items, note):
        link.send(items, guest_ip, dst=guest_var, src=host_var, footer_var=guest_var, note=note)

    def drop_game(why):
        nonlocal game_sock
        if game_sock is not None:
            log(why); game_sock.close(); game_sock = None

    def reset_guest():
        """The Switch left: forget its seat so the next join starts clean (keeps running for it)."""
        nonlocal join, guest_var, game, gbuf, next_update
        join = guest_var = None
        update_acked.clear()
        game, gbuf, next_update = GameStream("host"), b"", 0.0

    while time.monotonic() - t0 < seconds:
        socks = [relay_udp, relay_tcp, udp] + ([station] if station else []) + ([game_sock] if game_sock else [])
        r, _, _ = select.select(socks, [], [], 0.01)
        now = time.monotonic()
        # The Switch is seated once it acked session update 0: hand it to the PC game's farm.
        if bridge_port and game_sock is None and 0 in update_acked and now >= next_game_try:
            next_game_try = now + 2
            game_sock = connect_game(bridge_port)
            if game_sock is None:
                log("the PC game is not hosting yet: load your farm via Co-op > Host (Stardew Crossplay mod)")
        if game_sock is not None and game_sock in r:
            try:
                chunk = game_sock.recv(65536)
            except (BlockingIOError, ConnectionResetError):
                chunk = None
            if chunk == b"":
                drop_game("the PC game closed the farm connection")
            gbuf += chunk or b""
            while len(gbuf) >= 4 and len(gbuf) >= 4 + int.from_bytes(gbuf[:4], "little"):
                n = int.from_bytes(gbuf[:4], "little")
                game.send_message(gbuf[4:4 + n]); gbuf = gbuf[4 + n:]
        if guest_var is not None and link is not None:
            if game.ack_due(time.monotonic()):
                to_guest([game.ack_item()], "reliable ack next=%#06x" % game.link.recv_next)
            for item in game.due_items():
                to_guest([item], "game frame seq=%#06x%s" % (int.from_bytes(item[1][3:5], "big"),
                                                            " (resend)" if item[2] else ""))
        if relay_udp in r:
            pkt, frm = relay_udp.recvfrom(4096)
            if len(pkt) >= 12 and int.from_bytes(pkt[:4], "little") == ldn_mitm.MAGIC and pkt[4] == ldn_mitm.SCAN:
                me = our_ip or pia_tap.local_ip_for(frm[0])
                if not set_host(me):
                    continue
                relay_udp.sendto(ldn_mitm.build(ldn_mitm.SCAN_RESP, bytes(info), compressed=False), frm)
                log("scan from %s -> answered with the farm" % frm[0])
        if relay_tcp in r:
            station, frm = relay_tcp.accept(); station.setblocking(False)
            guest_ip = frm[0]
            log("station connected from %s" % guest_ip)
        if station is not None and station in r:
            try:
                chunk = station.recv(65536)
            except BlockingIOError:
                chunk = None
            if chunk == b"":
                log("station closed the relay connection"); station = None
                drop_game("the Switch left: closing its connection to the PC game")
                reset_guest()
            tcpbuf += chunk or b""
            while len(tcpbuf) >= 12:
                ln = int.from_bytes(tcpbuf[6:8], "little")
                if len(tcpbuf) < 12 + ln:
                    break
                t, comp, body, tcpbuf = tcpbuf[4], tcpbuf[5], tcpbuf[12:12 + ln], tcpbuf[12 + ln:]
                if comp:
                    body = pia_tap.expand_rle(body)
                if t == ldn_mitm.CONNECT and len(body) == 64:
                    me = our_ip or pia_tap.local_ip_for(guest_ip)
                    set_host(me)
                    info[168:232] = body
                    info[168 + 10], info[168 + 11], info[103] = 1, 1, 2
                    station.sendall(ldn_mitm.build(ldn_mitm.SYNC_NETWORK, bytes(info), compressed=False))
                    log("Connect from %s (node '%s') -> SyncNetwork sent; starting Pia"
                        % (guest_ip, body[12:44].split(b"\0")[0].decode(errors="replace")))
                    rec(rec="seat", ssid=ssid.hex(), guest_ip=guest_ip, node=body.hex())
                    link = PiaLink(udp, ssid, me, rec)
                    our_mac = ldn_mac(me)
                    const_id = pcn.ldn_constant_id(our_mac)
                else:
                    log("relay packet type %d (%d bytes) from station" % (t, len(body)))
        if link is not None and join is None and now >= next_net:
            next_net = now + 0.5
            net = pcn.build_net_conn_request(2, host_var, our_mac, link.network_id, [me, guest_ip],
                                             max_stations=8)
            link.send([(pcn.PROTO_NET, net, None)], guest_ip, dst=0, src=host_var, compress=True,
                      establishing=True, pktid=0, note="net 0x11 connection status")
        if join is not None and next_update and now >= next_update and 0 not in update_acked:
            next_update = now + 0.5
            upd = pcn.build_session_update(join, const_id, host_var, me, " ",
                                           host_token=join["identification_token"], update_sequence=0)
            link.send([(pcn.PROTO_SESSION, upd, None)], guest_ip, dst=pcn.SESSION_VAR, src=host_var,
                      footer_var=guest_var, note="session update 0")
        if udp in r:
            try:
                dg, addr = udp.recvfrom(65535)
            except (BlockingIOError, ConnectionResetError):
                dg = None
            if dg and link is not None and addr[0] != me:
                hdr, msgs = link.receive(dg, addr[0])
                for m in msgs:
                    p = m.payload
                    if m.proto == pcn.PROTO_SESSION and p[:1] == b"\x00":
                        j = pcn.parse_session_join(p)
                        if j is None:
                            log("  *** Session join that does not parse: %s" % p.hex())
                            open(os.path.join(HERE, "sv_join_raw.txt"), "a").write(p.hex() + "\n")
                            continue
                        first = join is None
                        join, guest_var = j, j["source_var"]
                        if first and not pi_farm:
                            keep = dict(protocols=j["protocols"], app_ver=j["app_ver"].hex(),
                                        token=j["identification_token"].hex(), raw=p.hex())
                            json.dump(keep, open(PARAMS, "w"), indent=1)
                            log("*** THE SWITCH ASKED TO JOIN: var=%#06x app_ver=%s protocols=%s token=%s"
                                % (guest_var, keep["app_ver"], j["protocols"], keep["token"]))
                            log("*** saved to sv_params.json")
                        link.send([(pcn.PROTO_SESSION, pcn.build_session_join_response(
                                       j, const_id, host_var, os.urandom(4)), None)],
                                  guest_ip, dst=guest_var, src=host_var, footer_var=guest_var,
                                  note="session join response")
                        next_update = now
                    elif m.proto == pcn.PROTO_SESSION and p[:1] == b"\x06" and len(p) >= 13:
                        seq = int.from_bytes(p[9:13], "big")
                        if seq not in update_acked:
                            update_acked.add(seq)
                            log("*** the Switch acknowledged session update %d" % seq)
                    elif m.proto == pcn.PROTO_RTT and p[:1] == b"\x00" and guest_var is not None:
                        link.send([(pcn.PROTO_RTT, pcn.build_rtt_response(p), None)], guest_ip,
                                  dst=pcn.SESSION_VAR, src=host_var, footer_var=guest_var, note="rtt reply")
                    elif m.proto == pcn.PROTO_SESSION and p[:1] == b"\x03" and guest_var is not None:
                        to_guest([(pcn.PROTO_SESSION, pcn.build_session_leave_response(p, os.urandom(4)), None)],
                                 "session leave response")
                        drop_game("the Switch left the farm")
                        reset_guest()
                    elif m.proto == pcn.PROTO_SESSION:
                        log("  *** Session type %d from the Switch: %s" % (p[0], p[:40].hex(" ")))
                    elif m.proto == 10 and guest_var is not None:
                        for msg in game.on_frame(p):
                            if game_sock is not None:
                                frame_out(game_sock, msg)
                    elif m.proto == 11:
                        log("  *** proto 11 (%d bytes)" % len(p))
    if link:
        log("protocols seen: %s" % link.counts)
    drop_game("stopping: closing the connection to the PC game")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--join", metavar="SWITCH_IP", help="the Switch's IP, or 'auto' to find it")
    ap.add_argument("--host", action="store_true")
    ap.add_argument("--ps4host", action="store_true", help="the PS4 hosts; the PC game joins it")
    ap.add_argument("--bridge", action="store_true",
                    help="relay for the PC game (SMAPI Stardew Crossplay mod): --join listens on 127.0.0.1:24643, "
                         "--host connects to the hosted farm on 127.0.0.1:24644")
    ap.add_argument("--our-ip", help="force our LAN IP in host mode (default: auto)")
    ap.add_argument("--pi-farm", metavar="FILE", help="--host on the Stardew Pi: offer the Switch farm the radio "
                    "sees (rf_join.py writes FILE) and hand a guest to rf_join on port %d" % RF_JOIN_PORT)
    ap.add_argument("--seconds", type=float, default=180)
    ap.add_argument("--log", metavar="FILE", help="write all output to FILE instead of the console")
    ap.add_argument("--capture", action="store_true", help="save every packet and message (debugging)")
    a = ap.parse_args()
    global CAPTURE
    CAPTURE = a.capture
    if a.log:
        sys.stdout = sys.stderr = open(a.log, "w", buffering=1, encoding="utf-8")
    if a.ps4host:
        run_ps4host()
    elif a.host:
        if a.pi_farm:
            run_host(10 ** 9, a.our_ip, RF_JOIN_PORT, a.pi_farm)
        else:
            run_host(a.seconds if not a.bridge or a.seconds != 180 else 10 ** 9, a.our_ip, 24644 if a.bridge else None)
    elif a.join:
        run_join(a.join, a.seconds if not a.bridge or a.seconds != 180 else 10 ** 9,
                 24643 if a.bridge else None)
    else:
        ap.print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("stopped")
