# Stardew Crossplay

Play Stardew Valley co-op between **PC, Nintendo Switch and PS4** on your home network. Any of the three can host a
farm, and the others join it from the normal Co-op menu.

The PS4 needs to be modded (homebrew-enabled). The Switch too, unless you use a Raspberry Pi.

- **PC:** a SMAPI mod with a small bridge program.
- **PS4:** a [GoldHEN](https://github.com/GoldHEN/GoldHEN) plugin.
- **Switch:** the game itself is not modded. You have two options:
  - **ldn_mitm:** a homebrew-enabled Switch runs [ldn_mitm](https://github.com/DefenderOfHyrule/ldn_mitm), which turns
    local wireless play into network play.
  - **Raspberry Pi:** the Switch stays completely unmodded and plays over its normal local wireless with a Raspberry
    Pi 3 Model B next to it. This works for Switch 1 and Switch 2.

Version v0.2.0 (beta).

## Requirements

You don't need all three devices. Any two work (PC and Switch, PC and PS4, or Switch and PS4), and all three can
also play together. Each device you want to use needs the following:

- **PC:** Windows, Stardew Valley 1.6.15 (tested with the GOG version) and [SMAPI](https://smapi.io) 4.5.2 or newer.
- **PS4:** GoldHEN, and Stardew Valley 1.66. Tested with the European version (CUSA26625).
- **Switch:** Stardew Valley 1.6.15.13, and either Atmosphère with ldn_mitm or a Raspberry Pi. Tested with
  [DefenderOfHyrule's ldn_mitm](https://github.com/DefenderOfHyrule/ldn_mitm) 1.22.0 and ldnmitm_config 2.2.0.
- **Raspberry Pi** (only for an unmodded Switch): a Raspberry Pi 3 Model B (other models have a different Wi-Fi chip
  and don't work as of right now), a microSD card of 8 GB or more, its power supply, an Ethernet cable to your
  router, and `prod.keys` dumped from your own Switch.

All devices must be connected to the same network. The Raspberry Pi must be connected by cable, because its Wi-Fi is
busy talking to the Switch consoles.

## Setup

### PC

1. Install SMAPI.
2. Download `StardewCrossplay-v0.2.0.zip` from [Releases](../../releases) and unzip it into the game's `Mods` folder.
   The download already includes Python, so you don't need to install anything else.
3. Allow the bridge through the Windows firewall. Open PowerShell as administrator and run these two commands once:
   ```
   New-NetFirewallRule -DisplayName "Stardew Crossplay UDP" -Direction Inbound -Protocol UDP -LocalPort 11452,12345,24645 -Action Allow
   New-NetFirewallRule -DisplayName "Stardew Crossplay TCP" -Direction Inbound -Protocol TCP -LocalPort 11452,24645 -Action Allow
   ```
4. Start the game with `StardewModdingAPI.exe` in the game folder. The mod starts the bridge automatically.

The download is made for Windows. On macOS or Linux, the mod would need Python 3 installed, plus
`pip install cryptography zstandard`. This has not been tested.

### Switch

1. Install [ldn_mitm](https://github.com/DefenderOfHyrule/ldn_mitm) on the Switch. Pick the release that matches your
   Atmosphère version. Version 1.22.0 was tested, but other ldn_mitm versions should work too if they run on your
   firmware.
2. Turn on LAN mode in ldn_mitm (in its overlay or its config app), and connect the Switch to the same network as
   the PC.
3. In Stardew Valley's Co-op menu, choose **Local Communication**, not Online Communication. Online Communication
   needs a Nintendo Account login and doesn't work with this mod.

### Switch (unmodded) + Switch 2

Only if your Switch doesn't use ldn_mitm.

1. Download `stardew-pi-20261215.img.xz` from [Releases](../../releases) and write it to the microSD card with
   [Raspberry Pi Imager](https://www.raspberrypi.com/software/) (*Choose OS* > *Use custom*).
2. When the card is written, Windows shows a drive called **bootfs**. Copy your `prod.keys` onto it.
3. Put the card in the Pi, connect the Ethernet cable, then the power. The first start takes about two minutes.
4. Open **http://stardew-pi.local:1970** in a browser. The status page shows who is hosting and who plays through
   the Pi. If it says *prod.keys missing*, repeat step 2.
5. Keep the Pi within a few metres of the Switch. In Stardew Valley's Co-op menu, choose **Local Communication**.

When the PC or the PS4 hosts, several Switch consoles can join through the Pi. When a Switch hosts, only the PC or
only the PS4 can join through the Pi, not both.

### PS4

1. Start GoldHEN and connect the PS4 to the same network as the other devices.
2. Turn on the plugin loader: open **GoldHEN > Plugin Settings** and turn on **Enable Plugins Loader**.
3. Turn on the FTP server: open **GoldHEN > Servers Settings** and turn on **Enable FTP Server**. Then connect to the
   PS4 with an FTP program (for example FileZilla), using the PS4's IP address and port **2121**.
4. Download `svbridge.prx` from [Releases](../../releases) and upload it to the folder `/data/GoldHEN/plugins/`.
   Create the folder if it doesn't exist.
5. Open the file `/data/GoldHEN/plugins.ini` (create it if it doesn't exist) and add these two lines. They tell
   GoldHEN to load the plugin for Stardew Valley:
   ```
   [CUSA26625]
   /data/GoldHEN/plugins/svbridge.prx
   ```
   `CUSA26625` is the European version, which is the one that was tested. If you have a different region, use the
   title ID of your version instead.
6. Close Stardew Valley completely and start it again. A "Stardew Crossplay" notice appears when the plugin is
   loaded. The plugin finds the PC and the Switch on the network automatically, so there is nothing else to set up.

## Play

- **To host,** start a farm as usual with Co-op > Host. It appears in the Co-op > Join list on the other devices.
- **To join,** open Co-op > Join. Farms hosted on a console are shown as `[NSW] name` (Switch) or `[PS4] name`.
- The Switch and the PS4 can also play together without the PC.

## Configuration

The mod creates its settings file, `Mods/StardewCrossplay/config.json`, the first time it runs. It has these settings:

- `HostForSwitch` (default `true`): when the PC hosts, the farm uses the data format of the Switch version, because
  the consoles need it to join. PC players who don't have this mod can't join such a farm. If you want to host for
  them instead, set this to `false`.
- `SwitchIp` (default empty): the Switch's IP address. You only need this if the mod can't find the Switch on its own.
- `Debug` (default `false`): records all network traffic to files next to the bridge. Useful for bug reports.
- `Python` (default `python`): which Python to use when the bundled one is missing, for example on macOS or Linux.

## Known issues

- A farm hosted on the PS4 can have only one Switch with ldn_mitm. More Switch consoles can join through a Raspberry
  Pi, and more PC players can still join.
- **Raspberry Pi, not working yet:** when a Switch hosts and the PC or the PS4 plays through the Pi, a second Switch
  joining ends the session after about 45 seconds.
- **Raspberry Pi:** a Switch that joins while another console is still loading in is sometimes sent back to the menu.
  Join again once the other one is in.
- **Raspberry Pi:** a farm hosted on the PS4 may only show up on the Switch after pressing *Refresh*.
- **Raspberry Pi:** don't update its kernel. The patched Wi-Fi driver only works with the kernel in the image.

## Troubleshooting

- **A farm doesn't show up, or joining fails:** this is almost always the Windows firewall. Check that you added the
  firewall rules from the PC setup. The bridge uses UDP ports 11452, 12345 and 24645, and TCP ports 11452 and 24645.
  If another program on the PC already uses one of these ports, the bridge can't use it. Close that program.
- **Logs on the PC:** the bridge writes its log to `Mods/StardewCrossplay/bridge.log`. SMAPI's log is at
  `%AppData%\StardewValley\ErrorLogs\SMAPI-latest.txt`.
- **Log on the PS4:** the plugin writes its log to `/data/svbridge.log`. You can download it over FTP.
- **The Switch doesn't see any farms:** check that LAN mode is turned on in ldn_mitm, and that the Switch is on the
  same network as the other devices.
- **Raspberry Pi:** its status page at http://stardew-pi.local:1970 shows a recent log.

If you have questions or find a bug, please open an issue.

## Uninstall

- **PC:** delete the `Mods/StardewCrossplay` folder. To remove the firewall rules, open PowerShell as administrator
  and run `Remove-NetFirewallRule -DisplayName "Stardew Crossplay*"`.
- **PS4:** delete `svbridge.prx` and remove its two lines from `/data/GoldHEN/plugins.ini`.

## Build

- **PC mod:** you need the .NET 6 SDK. Copy `StardewModdingAPI.dll` and these files from `smapi-internal/` into
  `pc/mod/refs/`: `0Harmony.dll`, `MonoMod.Common.dll` and `SMAPI.Toolkit.CoreInterfaces.dll`. Then run this in
  `pc/mod`: `dotnet build -c Release -p:GameDir="<game folder>"`. The finished mod folder contains:
  - `StardewCrossplay.dll` and `manifest.json`
  - `bridge/`, which is a copy of the `pc/bridge` folder
  - `bridge/python/` (Windows only): the [embeddable Python](https://www.python.org/downloads/windows/) 3.12.10. The
    win_amd64 wheels of cryptography, cffi, pycparser and zstandard are unpacked into its `site-packages/` folder,
    and its `python312._pth` file lists `python312.zip`, `.`, `site-packages` and `..`
- **PS4 plugin:** you need Linux, [zig](https://ziglang.org) 0.14.1, the
  [OpenOrbis toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain) v0.5.4,
  [GoldHEN_Plugins_SDK](https://github.com/GoldHEN/GoldHEN_Plugins_SDK) and
  [GoldHEN_Plugins_Repository](https://github.com/GoldHEN/GoldHEN_Plugins_Repository). Set their paths in
  `ps4/env.sh`. Then run `ps4/build_sdk.sh` once, and `ps4/build_plugin.sh` to build the plugin.
- **Raspberry Pi:** run `pi/build_image.sh` on any 64-bit Raspberry Pi to build the SD card image, or
  `pi/install.sh` on your own Raspberry Pi 3 Model B with Raspberry Pi OS Lite (64-bit) to install it there.
  `pi/driver/` holds the patched Wi-Fi driver (`brcmfmac-nexmon.patch`) and the nexmon firmware (with `nodeauth.c`).

## Credits

Made by Stef-ZT with [Claude Code](https://claude.com/claude-code) (Anthropic).

- [pokeldn](https://github.com/Decryptu/pokeldn), a fork of
  [MercuryEnigma/frlg-ldn-trade](https://github.com/MercuryEnigma/frlg-ldn-trade) and
  [tornadus/frlg-ldn-trade](https://github.com/tornadus/frlg-ldn-trade). The bridge's LDN and Pia code is based on it.
- [kinnay](https://github.com/kinnay), for the [LDN library](https://github.com/kinnay/LDN) and the
  [NintendoClients wiki](https://github.com/kinnay/NintendoClients/wiki).
- [ldn_mitm](https://github.com/spacemeowx2/ldn_mitm) and [DefenderOfHyrule's builds](https://github.com/DefenderOfHyrule/ldn_mitm),
  [SMAPI](https://smapi.io), [Python](https://www.python.org), [GoldHEN](https://github.com/GoldHEN/GoldHEN) and the
  [OpenOrbis toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain).
- [nexmon](https://github.com/seemoo-lab/nexmon) (seemoo-lab), the Wi-Fi firmware patching framework the Raspberry Pi
  part is built on.

This is an unofficial fan project. It is not affiliated with or endorsed by the makers of the game or the consoles.
You need your own copy of the game on every device.

## License

GNU AGPL-3.0. See `LICENSE` for details.
