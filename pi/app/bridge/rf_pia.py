#!/usr/bin/env python3
"""Pi radio bridge (Stardew Pi): the Pia host for every console that joins the Pi's LDN radio farm.

rf_host.py runs the radio side and writes STATE (json): ssid, our tap ip + radio MAC, the ips of the
consoles that joined over the air, and the PC it found on the LAN. This seats each console in one Pia
session (station index = last ip byte - 1, like LDN's participant slots) and gives each its own game
connection through the PC bridge's guest port (sv_join.py --host --bridge, TCP 24645, the PS4 path).

  python rf_pia.py STATE [--log FILE] [--capture]
"""
import sys, os, socket, select, time, json, argparse, threading
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sv_join as sj
from sv_join import PiaLink, GameStream, Capture, log, pcn, frame_bytes, frame_out, PS4_PORT


class Guest:
    def __init__(self, ip, link):
        self.ip, self.link = ip, link
        self.index = int(ip.rsplit(".", 1)[1]) - 1
        self.join = self.var = self.sock = None
        self.acked = set()
        self.game, self.buf = GameStream("rf%d" % self.index), b""
        self.next_net = self.next_try = 0.0

    def close_game(self, why):
        if self.sock is not None:
            log("console %d: %s" % (self.index, why)); self.sock.close(); self.sock = None
        self.game, self.buf = GameStream("rf%d" % self.index), b""


def read_state(path):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return None


def open_game(pc, kind=None, name="Switch"):
    """The guest port of the PC bridge or the PS4 plugin (svbridge version 2): 0xFF'PI <name>', 0xFF'JOIN', then
    game frames pass through both ways, one connection per console."""
    try:
        s = socket.create_connection((pc, PS4_PORT), timeout=2)
    except OSError:
        return ps4_pia_join(pc, name) if kind == "ps4" else None
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(frame_bytes(b"\xffPI " + name.encode("utf-8")[:32]) + frame_bytes(b"\xffJOIN"))
    s.setblocking(False)
    return s


def ps4_pia_join(pc, name):
    """the first svbridge release has no guest port: join it like a modded Switch (one Switch only)."""
    mine, theirs = socket.socketpair()
    def join():
        try:
            sj.run_join(pc, 10 ** 9, game_sock=theirs, bind_ip=sj.pia_tap.local_ip_for(pc), name=name)
        except Exception as e:
            log("PS4 join failed: %r" % e)
        finally:
            theirs.close()   # wakes the console's side: it retries in 2 s
    threading.Thread(target=join, daemon=True).start()
    mine.setblocking(False)
    return mine


def run(state_path):
    rec = Capture("rf")
    udp = sj.udp_socket()
    host_var = int.from_bytes(os.urandom(2), "big") % 0xFFF0 + 2
    guests, st, ssid = {}, None, None
    update_seq, next_update, next_state = 0, 0.0, 0.0
    host_token = None   # fixed while anyone is seated: a host whose token changes makes the others leave
    log("Pia host for the Pi radio farm: waiting for %s and consoles" % state_path)

    def seated():
        return sorted((g for g in guests.values() if g.join), key=lambda g: g.index)

    def members_changed():
        nonlocal update_seq, next_update
        update_seq, next_update = update_seq + 1, 0.0

    def to(g, items, note):
        g.link.send(items, g.ip, dst=g.var, src=host_var, footer_var=g.var, note=note)

    def unseat(g, why):
        g.close_game(why)
        was = g.join is not None
        g.join = g.var = None
        g.acked.clear()
        if was:
            members_changed()

    while True:
        socks = [udp] + [g.sock for g in guests.values() if g.sock]
        r, _, _ = select.select(socks, [], [], 0.01)
        now = time.monotonic()

        if now >= next_state:   # the radio side: who is on the air (rf_host.py updates it on every join/leave)
            next_state = now + 0.5
            new = read_state(state_path)
            if new and (st is None or new["ssid"] != st["ssid"]):
                for g in guests.values():
                    unseat(g, "radio farm restarted")
                guests.clear()
                ssid = bytes.fromhex(new["ssid"])
                log("radio farm ssid %s, we are %s" % (new["ssid"], new["ip"]))
            if new:
                st = new
                me, mac = st["ip"], bytes.fromhex(st["mac"].replace(":", ""))
                const_id = pcn.ldn_constant_id(mac)
                for ip in [ip for ip in guests if ip not in st.get("guests", [])]:
                    unseat(guests.pop(ip), "left the radio farm")
                for ip in st.get("guests", []):
                    if ip not in guests:
                        guests[ip] = Guest(ip, PiaLink(udp, ssid, me, rec))
                        log("console %d (%s) joined the radio farm: starting Pia" % (guests[ip].index, ip))

        for g in list(guests.values()):
            if g.join is None and now >= g.next_net:   # Net 0x11: every station of the session, us first
                g.next_net = now + 0.5
                stations = [me] + [x.ip for x in sorted(guests.values(), key=lambda x: x.index)]
                net = pcn.build_net_conn_request(2, host_var, mac, g.link.network_id, stations, max_stations=8)
                g.link.send([(pcn.PROTO_NET, net, None)], g.ip, dst=0, src=host_var, compress=True,
                            establishing=True, pktid=0, note="net 0x11 connection status")

        members = seated()
        if not members:
            host_token = None
        elif host_token is None:
            host_token = members[0].join["identification_token"]
        if members and now >= next_update:   # the station list, until every seated console acked it
            next_update = now + 0.5
            for g in members:
                if update_seq in g.acked:
                    continue
                upd = pcn.build_session_update(members[0].join, const_id, host_var, me, " ",
                                               host_token=host_token, update_sequence=update_seq,
                                               guests=[x.join for x in members], indices=[x.index for x in members])
                g.link.send([(pcn.PROTO_SESSION, upd, None)], g.ip, dst=pcn.SESSION_VAR, src=host_var,
                            footer_var=g.var, note="session update %d (%d consoles)" % (update_seq, len(members)))

        for g in members:
            if g.sock is None and g.acked and now >= g.next_try and st.get("pc"):
                g.next_try = now + 2
                kind = st.get("host_kind") or "pc"
                g.sock = open_game(st["pc"], kind, st.get("names", {}).get(g.ip) or "Switch")
                log("console %d: %s" % (g.index, "joining the %s farm at %s" % (kind.upper(), st["pc"]) if g.sock
                                         else "the PC bridge at %s is not reachable (is the PC hosting?)" % st["pc"]))
            if g.sock is not None and g.sock in r:
                try:
                    chunk = g.sock.recv(65536)
                except (BlockingIOError, ConnectionResetError):
                    chunk = None
                if chunk == b"":
                    g.close_game("the host closed the farm connection"); continue
                g.buf += chunk or b""
                while len(g.buf) >= 4 and len(g.buf) >= 4 + int.from_bytes(g.buf[:4], "little"):
                    n = int.from_bytes(g.buf[:4], "little")
                    g.game.send_message(g.buf[4:4 + n]); g.buf = g.buf[4 + n:]
            if g.game.ack_due(time.monotonic()):
                to(g, [g.game.ack_item()], "reliable ack")
            for item in g.game.due_items():
                to(g, [item], "game frame")

        if udp not in r:
            continue
        try:
            dg, addr = udp.recvfrom(65535)
        except (BlockingIOError, ConnectionResetError):
            continue
        g = guests.get(addr[0])
        if g is None:
            continue
        _, msgs = g.link.receive(dg, addr[0])
        for m in msgs:
            p = m.payload
            if m.proto == pcn.PROTO_SESSION and p[:1] == b"\x00":
                j = pcn.parse_session_join(p)
                if j is None:
                    log("  *** console %d: Session join that does not parse: %s" % (g.index, p.hex())); continue
                first = g.join is None
                g.join, g.var = j, j["source_var"]
                to(g, [(pcn.PROTO_SESSION, pcn.build_session_join_response(
                    j, const_id, host_var, os.urandom(4), station_index=g.index), None)], "session join response")
                if first:
                    log("console %d asked to join (var %#06x)" % (g.index, g.var))
                    members_changed()
            elif m.proto == pcn.PROTO_SESSION and p[:1] == b"\x06" and len(p) >= 13:
                seq = int.from_bytes(p[9:13], "big")
                if seq not in g.acked:
                    g.acked.add(seq); log("console %d acknowledged session update %d" % (g.index, seq))
            elif m.proto == pcn.PROTO_RTT and p[:1] == b"\x00" and g.var is not None:
                g.link.send([(pcn.PROTO_RTT, pcn.build_rtt_response(p), None)], g.ip,
                            dst=pcn.SESSION_VAR, src=host_var, footer_var=g.var, note="rtt reply")
            elif m.proto == pcn.PROTO_SESSION and p[:1] == b"\x03" and g.var is not None:
                to(g, [(pcn.PROTO_SESSION, pcn.build_session_leave_response(p, os.urandom(4)), None)],
                   "session leave response")
                unseat(g, "left the farm")
            elif m.proto == pcn.PROTO_SESSION:
                log("  *** console %d: Session type %d: %s" % (g.index, p[0], p[:40].hex(" ")))
            elif m.proto == 10 and g.var is not None:
                for msg in g.game.on_frame(p):
                    if g.sock is not None:
                        frame_out(g.sock, msg)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("state")
    ap.add_argument("--log", metavar="FILE")
    ap.add_argument("--capture", action="store_true")
    a = ap.parse_args()
    sj.CAPTURE = a.capture
    if a.log:
        sys.stdout = sys.stderr = open(a.log, "w", buffering=1, encoding="utf-8")
    run(a.state)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("stopped")
