#!/bin/bash
# builds ps4/build/svbridge.prx
set -e; D="$(cd "$(dirname "$0")" && pwd)"; . "$D/env.sh"; O="$D/build"; mkdir -p "$O/obj"
for f in "$D"/plugin/*.c $GP/common/plugin_common.c; do $Z cc $CFLAGS -I"$D/plugin" -c "$f" -o "$O/obj/$(basename ${f%.c}).o"; done
$Z ld.lld "$O/sdk/crtprx.o" "$O"/obj/*.o -o "$O/svbridge.elf" -m elf_x86_64 -pie --script $T/link.x -e _init --eh-frame-hdr -L$T/lib -L"$O/sdk" -lSceLibcInternal -lGoldHEN_Hook -lkernel -lSceSysmodule -lSceNet -lSceUserService
cd "$O" && $T/bin/linux/create-fself -in=svbridge.elf -out=svbridge.oelf --lib=svbridge.prx --paid 0x3800000000000011 
ls -la "$O/svbridge.prx"
