# shared paths for the PS4 plugin build; override any of them in the environment
Z=${ZIG:-$(command -v zig || echo ~/Projects/sv/tools/zig-x86_64-linux-0.14.1/zig)}   # zig 0.14.1
T=${OO_PS4_TOOLCHAIN:-~/.local/dl/oo/OpenOrbis/PS4Toolchain}   # OpenOrbis toolchain v0.5.4 (llvm-18)
GH=${GOLDHEN_SDK:-~/.local/dl/goldhen-sdk}                     # GoldHEN/GoldHEN_Plugins_SDK
GP=${GOLDHEN_PLUGINS:-~/.local/dl/goldhen-plugins}             # GoldHEN/GoldHEN_Plugins_Repository (common/)
CFLAGS="-target x86_64-freebsd-none -fPIC -funwind-tables -fno-stack-protector -fshort-wchar -nostdinc -isystem $T/include -I$GH/include -I$GP/common -D__FINAL__=1 -D__USE_PRINTF__ -O2 -Wall -Wno-unused -ffile-prefix-map=$GP=goldhen-plugins -ffile-prefix-map=$GH=goldhen-sdk -ffile-prefix-map=$HOME=~"
export OO_PS4_TOOLCHAIN=$T
