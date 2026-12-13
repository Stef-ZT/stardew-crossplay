#!/bin/bash
# builds libGoldHEN_Hook.a + crtprx.o into ps4/build/sdk
set -e; . "$(dirname "$0")/env.sh"; O="$(dirname "$0")/build/sdk"; mkdir -p "$O"
$Z cc -target x86_64-linux-none -ffreestanding -nostdlib -fno-builtin -fPIC -fshort-wchar -nostdinc -isystem $T/include -c $GH/crt/crtprx.c -o $O/crtprx.o
for f in $GH/source/*.c; do $Z cc $CFLAGS -D__USE_KLOG__ -DDEBUG=0 -c $f -o $O/$(basename ${f%.c}).o; done
rm -f $O/libGoldHEN_Hook.a; $Z ar rcs $O/libGoldHEN_Hook.a $O/[A-Z]*.o
echo ok
