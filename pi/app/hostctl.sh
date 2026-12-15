#!/bin/bash
# Reliable control for the RF host. Usage: hostctl.sh {start|stop|status}
export PATH=/usr/sbin:/sbin:$PATH
BASE="$(cd "$(dirname "$0")" && pwd)"
PIDF=$BASE/rf_host.pid
LOG=$BASE/rf_host.log
PIAPID=$BASE/pia_host.pid
PIALOG=$BASE/pia_host.log
do_stop() {
  [ -f "$PIAPID" ] && kill "$(cat $PIAPID)" 2>/dev/null; rm -f "$PIAPID"
  [ -f "$PIDF" ] && kill -9 "$(cat $PIDF)" 2>/dev/null
  pkill -9 -f rf_host.py 2>/dev/null
  pkill -9 -f rf_join.py 2>/dev/null
  pkill -f "sv_join.py --host" 2>/dev/null
  ip link del ldn0 2>/dev/null
  sleep 2
  iw dev ldn del 2>/dev/null
  ip link del ldn-tap 2>/dev/null
  rm -f "$PIDF" "$BASE/join_busy" "$BASE/rf_session.json"
}
case "$1" in
  stop) do_stop; echo stopped ;;
  status)
    if [ -f "$PIDF" ] && ps -p "$(cat $PIDF)" >/dev/null; then echo "RUNNING pid=$(cat $PIDF)"; else echo "NOT RUNNING"; fi
    [ -f "$PIAPID" ] && ps -p "$(cat $PIAPID)" >/dev/null && echo "pia host RUNNING" || echo "pia host NOT RUNNING"
    cat $BASE/rf_session.json 2>/dev/null; echo
    iw dev ldn info 2>/dev/null | grep -E "channel|type" ;;
  start)
    do_stop
    rfkill unblock all; nmcli dev set wlan0 managed no 2>/dev/null; ip link set wlan0 down
    sleep 1
    [ -s "$LOG" ] && mv "$LOG" "$LOG.1"   # keep the last run (a crash message) for the next look
    : > "$LOG"
    [ -f $BASE/fwprep.on ] && bash $BASE/fwprep.sh >> "$LOG" 2>&1
    cd $BASE
    nohup ./venv/bin/python rf_host.py >> "$LOG" 2>&1 &
    echo $! > "$PIDF"
    echo "started pid=$(cat $PIDF)"
    rm -f $BASE/rf_session.json
    nohup ./venv/bin/python bridge/rf_pia.py $BASE/rf_session.json --log "$PIALOG" >/dev/null 2>&1 &
    echo $! > "$PIAPID"
    echo "pia host pid=$(cat $PIAPID) log=$PIALOG" ;;
  join)   # "join auto" = autotest of radio variants, no PC needed. step 3: a Switch hosts, the PC joins it through the Pi radio (rf_join.py)
    do_stop
    rfkill unblock all; nmcli dev set wlan0 managed no 2>/dev/null; ip link set wlan0 down
    sleep 1
    cd $BASE
    [ "$2" = auto ] && export AUTOTEST=1
    nohup ./venv/bin/python rf_join.py > rf_join.log 2>&1 &
    echo $! > "$PIDF"
    # host half: offers the Switch farm to the PC and PS4 on the LAN, seats a PS4 and hands it to rf_join
    nohup ./venv/bin/python bridge/sv_join.py --host --pi-farm $BASE/rf_farm.bin --log ps4_host.log >/dev/null 2>&1 &
    echo "join mode pid=$(cat $PIDF) log=rf_join.log" ;;
  *) echo "usage: $0 {start|join|stop|status}" ;;
esac
