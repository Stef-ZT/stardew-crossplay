# Stardew Crossplay

Co-op in Stardew Valley between **PC, Nintendo Switch and PS4**, on one home network. Any of them can host,
the others join from the normal Co-op menu.

As of now, the Switch and the PS4 need to be homebrew-enabled.

- **PC:** a SMAPI mod with a small bridge program.
- **Switch:** no mod on the Switch; it needs [ldn_mitm](https://github.com/DefenderOfHyrule/ldn_mitm), which turns
  local wireless play into LAN play.
- **PS4:** a [GoldHEN](https://github.com/GoldHEN/GoldHEN) plugin.

**Planned (work in progress):** play with an unmodified Switch over its normal local wireless, without ldn_mitm,
through a small extra device next to the PC such as a Raspberry Pi or an ESP32.

Version 0.1.0 (beta).

## Requirements

Any two of the three devices are enough (PC + Switch, PC + PS4 or Switch + PS4), and all three can
play together. For each device you use:

- **The PC:** Windows, Stardew Valley 1.6.15 (tested with GOG) and [SMAPI](https://smapi.io) 4.5.2 or newer.
- **The Switch:** Atmosphère with ldn_mitm (tested: [DefenderOfHyrule's ldn_mitm](https://github.com/DefenderOfHyrule/ldn_mitm) 1.22.0 with ldnmitm_config
  2.2.0); Stardew Valley 1.6.15.13.
- **The PS4:** GoldHEN; Stardew Valley 1.66 (tested with the European version, CUSA26625).
- **All devices on the same network.**

## Setup

### PC

1. Install SMAPI.
2. Download `StardewCrossplay-0.1.0.zip` from [Releases](../../releases) and unzip it into the game's `Mods` folder.
   It includes everything the bridge needs (a bundled Python for Windows); nothing else to install.
3. Allow the bridge through the Windows firewall (once, in an administrator PowerShell):
   ```
   New-NetFirewallRule -DisplayName "Stardew Crossplay UDP" -Direction Inbound -Protocol UDP -LocalPort 11452,12345,24645 -Action Allow
   New-NetFirewallRule -DisplayName "Stardew Crossplay TCP" -Direction Inbound -Protocol TCP -LocalPort 11452,24645 -Action Allow
   ```
4. Start the game through SMAPI: run `StardewModdingAPI.exe` in the game folder. The mod starts the bridge by itself.

The download is for Windows. On macOS or Linux the mod would use an installed Python 3 with
`pip install cryptography zstandard`; that is untested.

### Switch

1. Install [ldn_mitm](https://github.com/DefenderOfHyrule/ldn_mitm) on the Switch, the release that matches your Atmosphère version (tested: 1.22.0).
   Other ldn_mitm builds should work too, as long as they run on your firmware.
2. Turn on ldn_mitm's LAN mode (its overlay or config app) and connect the Switch to the same network as the PC.

### PS4

1. Connect the PS4, running GoldHEN, to the same network as the other devices.
2. Turn on GoldHEN's plugin loader: open **GoldHEN > Plugin Settings** and turn on **Enable Plugins Loader**.
3. Copy files to the PS4 over FTP: open **GoldHEN > Servers Settings** and turn on **Enable FTP Server**, then connect
   with an FTP program (for example FileZilla) to the PS4's IP address on port **2121**.
4. Upload `svbridge.prx` from [Releases](../../releases) into the folder `/data/GoldHEN/plugins/` (create it if it's
   missing).
5. In `/data/GoldHEN/plugins.ini` (create it if it's missing), add these two lines, which load the plugin for
   Stardew Valley:
   ```
   [CUSA26625]
   /data/GoldHEN/plugins/svbridge.prx
   ```
   `CUSA26625` is the European version, the one tested. For another region, use that version's title ID instead.
6. Close Stardew Valley completely and start it again. A notice "Stardew Crossplay" shows that the plugin is loaded.
   It finds the PC and the Switches on the network by itself; nothing to set up.

## Play

- **Host** as usual (Co-op > Host). The farm shows up in the other devices' Co-op > Join lists.
- **Join** from Co-op > Join. Console farms are listed as `[NSW] name` and `[PS4] name`.
- The Switch and the PS4 can also play together without the PC.

## Configuration

The mod's settings are in `Mods/StardewCrossplay/config.json` (created at the first start):

- `HostForSwitch` (default `true`): farms the PC hosts use the Switch's data layout, which the consoles need to join.
  PC players without this mod can't join such a farm; set it to `false` to host for them instead.
- `SwitchIp` (default empty): the Switch's IP address, for when it isn't found on the network by itself.
- `Debug` (default `false`): records every packet and message next to the bridge, for bug reports.
- `Python` (default `python`): the Python to use when the bundled one is missing (macOS, Linux).

## Known issues

- A farm hosted on the PS4 can have only one Switch console. More PC players can still join.

## Troubleshooting

- **A farm doesn't show up, or joining fails:** almost always the Windows firewall. Check the rules from the PC
  setup. The bridge uses UDP 11452, 12345 and 24645 and TCP 11452 and 24645. If another program on the PC already
  uses one of these ports, the bridge can't use it: close that program.
- **Logs on the PC:** the bridge writes `Mods/StardewCrossplay/bridge.log`; SMAPI's log is
  `%AppData%\StardewValley\ErrorLogs\SMAPI-latest.txt`.
- **Log on the PS4:** `/data/svbridge.log` (over FTP).
- **The Switch doesn't see farms:** check that ldn_mitm's LAN mode is on and the Switch is on the same network.

Questions or bugs: open an issue.

## Uninstall

- **The PC:** delete the `Mods/StardewCrossplay` folder, and the two firewall rules
  (`Remove-NetFirewallRule -DisplayName "Stardew Crossplay*"` in an administrator PowerShell).
- **The PS4:** delete `svbridge.prx` and its two lines in `/data/GoldHEN/plugins.ini`.

## Build

- **PC mod:** .NET 6 SDK. Copy `StardewModdingAPI.dll`, and from `smapi-internal/` the files `0Harmony.dll`,
  `MonoMod.Common.dll` and `SMAPI.Toolkit.CoreInterfaces.dll`, into `pc/mod/refs/`, then in `pc/mod`:
  `dotnet build -c Release -p:GameDir="<game folder>"`. The mod folder holds:
  - `StardewCrossplay.dll` and `manifest.json`
  - `bridge/`: the `pc/bridge` folder
  - `bridge/python/` (Windows): the [embeddable Python](https://www.python.org/downloads/windows/) 3.12.10, with the
    win_amd64 wheels of cryptography, cffi, pycparser and zstandard unpacked into `site-packages/`, and
    `python312._pth` listing `python312.zip`, `.`, `site-packages` and `..`
- **PS4 plugin:** Linux, [zig](https://ziglang.org) 0.14.1, the
  [OpenOrbis toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain) v0.5.4,
  [GoldHEN_Plugins_SDK](https://github.com/GoldHEN/GoldHEN_Plugins_SDK) and
  [GoldHEN_Plugins_Repository](https://github.com/GoldHEN/GoldHEN_Plugins_Repository) (paths in `ps4/env.sh`).
  Run `ps4/build_sdk.sh` once, then `ps4/build_plugin.sh`.

## Credits

Made by Stef-ZT with Claude Code.

- [pokeldn](https://github.com/Decryptu/pokeldn) (forked from
  [MercuryEnigma/frlg-ldn-trade](https://github.com/MercuryEnigma/frlg-ldn-trade) and
  [tornadus/frlg-ldn-trade](https://github.com/tornadus/frlg-ldn-trade)): the LDN and Pia code the bridge builds on.
- [kinnay](https://github.com/kinnay): the [LDN library](https://github.com/kinnay/LDN) and the
  [NintendoClients wiki](https://github.com/kinnay/NintendoClients/wiki).
- [ldn_mitm](https://github.com/spacemeowx2/ldn_mitm) and [DefenderOfHyrule's builds](https://github.com/DefenderOfHyrule/ldn_mitm), [SMAPI](https://smapi.io), [Python](https://www.python.org),
  [GoldHEN](https://github.com/GoldHEN/GoldHEN) and the [OpenOrbis toolchain](https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain).

This is an unofficial fan project. It isn't affiliated with or endorsed by the makers of the game or the consoles.
You need your own copy of the game on every device.

## License

GNU AGPL-3.0, see `LICENSE`.
