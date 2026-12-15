#!/usr/bin/env python3
"""
Stardew Pi supervisor (systemd service, root): picks the radio mode by itself and serves a status page.

  host mode  (hostctl.sh start): a PC hosts with the Stardew Crossplay mod -> unmodded Switches join it over the
             Pi's radio. Chosen while the PC's farm answers our LAN scan as "PC Host".
  join mode  (hostctl.sh join):  otherwise -> the Pi looks for a Switch farm on the air and offers it to the PC
             and the PS4 (one of them at a time).
Never switches while someone plays a Switch farm through the Pi (rf_join's join_busy file).
Status page: http://<pi>:1970/.
"""
import os, re, sys, time, html, json, socket, subprocess, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
HOSTCTL = os.path.join(BASE, "hostctl.sh")
BUSY = os.path.join(BASE, "join_busy")
FARM_FILE = os.path.join(BASE, "rf_farm.bin")
SESSION = os.path.join(BASE, "rf_session.json")   # rf_host.py: the Switches on our radio farm
KEYS = ("/boot/firmware/prod.keys", "/boot/prod.keys", os.path.join(BASE, "prod.keys"))
MAGIC, PORT, SCAN, SCAN_RESP = 0x11451400, 11452, 0, 1
PC_GRACE = 20            # s without a PC farm before leaving host mode (a scan can miss)
state = {"mode": None, "pc": None, "since": time.time(), "note": ""}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def farm_name(info):
    m = re.search(rb"farmName\n([^\n]*)\n", info)
    return m.group(1).decode("utf-8", "replace") if m else "?"


def find_pc_farm():
    """-> (ip, farm name, "PC"/"PS4") of a PC (mod) or PS4 (plugin) hosting: they answer ldn_mitm scans as
    'PC Host' / 'PS4 Host'. Else None."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.3)
    try:
        s.sendto(MAGIC.to_bytes(4, "little") + bytes([SCAN, 0]) + bytes(6), ("255.255.255.255", PORT))
        end = time.time() + 1.2
        while time.time() < end:
            try:
                pkt, frm = s.recvfrom(4096)
            except socket.timeout:
                continue
            if len(pkt) > 12 and int.from_bytes(pkt[:4], "little") == MAGIC and pkt[4] == SCAN_RESP:
                body = pkt[12:]
                if pkt[5]:   # compressed: the PC bridge answers uncompressed, a Switch may not; not a PC
                    continue
                if body[116:124] in (b"PC Host\0", b"PS4 Host"):
                    return frm[0], farm_name(body), "PS4" if body[116:119] == b"PS4" else "PC"
    except OSError as e:
        state["note"] = "LAN scan failed: %s" % e
    finally:
        s.close()
    return None


def running():
    r = subprocess.run([HOSTCTL, "status"], capture_output=True, text=True)
    return r.stdout.startswith("RUNNING")


def set_mode(mode):
    log("mode ->", mode)
    subprocess.run([HOSTCTL, "start" if mode == "host" else "join"], capture_output=True)
    state.update(mode=mode, since=time.time())


def who_joined_radio_farm():
    """Host mode: the Switches on the Pi's radio farm, by their account name."""
    try:
        st = json.load(open(SESSION))
    except (OSError, ValueError):
        return "nobody"
    names = st.get("names", {})
    return ", ".join('Switch "%s"' % (names.get(ip) or "?") for ip in st.get("guests", [])) or "nobody"


def who_joined_switch_farm():
    """Join mode: rf_join writes the joiner's address to join_busy; 127.0.0.1 is our own PS4 half."""
    try:
        frm = open(BUSY).read().strip()
    except OSError:
        return "nobody"
    return "PS4" if frm == "127.0.0.1" else "PC (%s)" % frm


def keys_path():
    return next((p for p in KEYS if os.path.exists(p)), None)


def supervise():
    pc_seen = 0.0
    while True:
        if not keys_path():
            state["note"] = "prod.keys missing: copy it onto the SD card (the boot partition), then restart the Pi"
            if state["mode"]:
                subprocess.run([HOSTCTL, "stop"], capture_output=True); state["mode"] = None
            time.sleep(5); continue
        state["note"] = ""
        pc = find_pc_farm()
        state["pc"] = pc
        if pc:
            pc_seen = time.time()
        want = "host" if time.time() - pc_seen < PC_GRACE else "join"
        if want != state["mode"]:
            if state["mode"] == "join" and os.path.exists(BUSY):
                state["note"] = "a PC / PS4 farm is up, but someone plays a Switch farm through the Pi: waiting"
            else:
                set_mode(want)
        elif not running():
            log("the %s mode stopped: restarting it" % want)
            set_mode(want)
        time.sleep(3)


def tail(name, n=12):
    try:
        return open(os.path.join(BASE, name), errors="replace").read().splitlines()[-n:]
    except OSError:
        return []


class Status(BaseHTTPRequestHandler):
    def do_GET(self):
        mode = state["mode"]
        # while someone plays, rf_join stops scanning and rf_farm.bin goes stale: the farm is still there
        fresh = mode == "join" and os.path.exists(FARM_FILE) and (os.path.exists(BUSY) or time.time() - os.path.getmtime(FARM_FILE) < 15)
        if mode == "host":
            status = (("PC is hosting: Switches can join through the Pi" if state["pc"][2] == "PC" else
                       "PS4 is hosting: Switches can join through the Pi") if state["pc"]
                      else "Host stopped: looking again in a few seconds")
        elif fresh:
            status = "Switch is hosting: the PC or the PS4 can join through the Pi (one at a time)"
        else:
            status = "Looking for a host (PC / PS4 / Switch)" if mode else "stopped"
        rows = [("Status", status),
                ("prod.keys", keys_path() or "MISSING"),
                ("Farm on the network", "%s farm \"%s\" (%s)" % (state["pc"][2], state["pc"][1], state["pc"][0]) if state["pc"] else "none")]
        if mode == "join":
            rows.append(("Switch farm on the air", farm_name(open(FARM_FILE, "rb").read()) if fresh else "none"))
            rows.append(("Playing through the Pi", who_joined_switch_farm()))
        elif mode == "host":
            rows.append(("Playing through the Pi", who_joined_radio_farm()))
        if state["note"]:
            rows.append(("Note", state["note"]))
        log_lines = tail("rf_host.log" if mode == "host" else "rf_join.log")
        body = ("<!DOCTYPE html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='5'>"
                "<title>Stardew Pi</title><style>body{font-family:sans-serif;max-width:46em;margin:2em auto;"
                "padding:0 1em}td{padding:.3em 1em .3em 0;vertical-align:top}pre{background:#eee;padding:1em;"
                "overflow-x:auto;font-size:.85em}</style></head><body><h1>Stardew Pi</h1><table>"
                + "".join("<tr><td><b>%s</b></td><td>%s</td></tr>" % (html.escape(k), html.escape(str(v)))
                          for k, v in rows)
                + "</table><h2>Recent log</h2><pre>%s</pre></body></html>" % html.escape("\n".join(log_lines)))
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("STATUS_PORT", "1970"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Status)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log("status page on port %d" % port)
    try:
        supervise()
    finally:
        subprocess.run([HOSTCTL, "stop"], capture_output=True)
