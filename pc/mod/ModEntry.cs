using System;
using System.Collections.Generic;
using System.IO;
using HarmonyLib;
using Netcode;
using StardewValley.Mods;
using StardewModdingAPI;
using StardewValley.Menus;
using StardewValley.Network;

namespace SwitchBridge
{
    public class ModConfig
    {
        /// <summary>Co-op farms this PC hosts use the Switch's net layout and accept a Switch through
        /// sv_join.py --host --bridge. Turn off to host PC players who don't have this mod.</summary>
        public bool HostForSwitch { get; set; } = true;

        /// <summary>The Python command; "python" and "py" are tried after it.</summary>
        public string Python { get; set; } = "python";

        /// <summary>The Switch's IP for joining; empty = find it on the network.</summary>
        public string SwitchIp { get; set; } = "";

        /// <summary>Save every packet and message next to the bridge (for troubleshooting).</summary>
        public bool Debug { get; set; } = false;
    }

    /// <summary>Co-op > Join LAN Game > address "switch" (or "switch:IP") joins a Switch-hosted farm, "ps4" a PS4-hosted one.
    /// Co-op > Host lets a Switch join (config HostForSwitch). The mod runs the bridge (bridge/sv_join.py) itself.</summary>
    public class ModEntry : Mod
    {
        public const int DefaultPort = 24643;
        private static IMonitor monitor;
        private static ModConfig config;

        /// <summary>While set, new objects get the Switch's net field layout. The Switch build has no
        /// modData net field (seen: its Farmer and Item data skip exactly that 4-byte field).</summary>
        internal static bool SwitchLayout;

        internal static void Log(string text) => monitor?.Log(text, LogLevel.Info);
        internal static void Error(string text) => monitor?.Log(text, LogLevel.Error);

        public override void Entry(IModHelper helper)
        {
            monitor = Monitor;
            config = helper.ReadConfig<ModConfig>();
            Bridge.Init(helper.DirectoryPath, config);
            // Hosted farms are built while loading, before any Switch connects: pick the layout up front.
            SwitchLayout = config.HostForSwitch;
            helper.Events.GameLoop.ReturnedToTitle += (_, _) => SwitchLayout = config.HostForSwitch;
            PatchServer(new Harmony(ModManifest.UniqueID + ".server"));
            FarmFinder.Patch(new Harmony(ModManifest.UniqueID + ".ps4"));
            helper.Events.GameLoop.UpdateTicked += (_, _) => FarmFinder.Tick();
            var harmony = new Harmony(ModManifest.UniqueID);
            harmony.Patch(AccessTools.Constructor(typeof(FarmhandMenu), new[] { typeof(Client) }),
                prefix: new HarmonyMethod(typeof(ModEntry), nameof(BeforeFarmhandMenu)));
            harmony.Patch(AccessTools.Method(typeof(Client), "receiveAvailableFarmhands"),
                prefix: new HarmonyMethod(typeof(ModEntry), nameof(BeforeAvailableFarmhands)));
            harmony.Patch(AccessTools.Method(typeof(NetFields), nameof(NetFields.AddField)),
                prefix: new HarmonyMethod(typeof(ModEntry), nameof(BeforeAddField)));
            Log("Ready: Co-op > Join LAN Game > type 'switch' to join a Switch farm."
                + (config.HostForSwitch ? " Co-op > Host: the Switch can join your farm." : ""));
        }

        private static void PatchServer(Harmony harmony)
        {
            harmony.Patch(AccessTools.Constructor(typeof(GameServer), new[] { typeof(bool) }),
                postfix: new HarmonyMethod(typeof(ModEntry), nameof(AfterGameServer)));
        }

        // Every co-op host also listens for the Switch bridge (not split-screen).
        private static void AfterGameServer(GameServer __instance, bool local_multiplayer)
        {
            if (!config.HostForSwitch || local_multiplayer)
                return;
            var servers = (List<Server>)AccessTools.Field(typeof(GameServer), "servers").GetValue(__instance);
            servers.Add(new PiaBridgeServer(__instance));
        }

        // Swap the LAN client for the bridge client before the menu stores and connects it.
        private static void BeforeFarmhandMenu(ref Client client)
        {
            SwitchLayout = false;   // joining a PC farm: BeforeAvailableFarmhands picks the host's layout
            if (client is not LidgrenClient lan || lan.address == null)
                return;
            string[] parts = lan.address.Trim().Split(':');
            if (parts[0].Equals("ps4", StringComparison.OrdinalIgnoreCase))
            {
                client = Ps4Client();
                return;
            }
            if (!parts[0].Equals("switch", StringComparison.OrdinalIgnoreCase))
                return;
            string ip = parts.Length > 1 && parts[1].Trim().Length > 0 ? parts[1].Trim()
                : config.SwitchIp.Trim().Length > 0 ? config.SwitchIp.Trim() : "auto";
            client = SwitchClient(ip);
        }

        /// <summary>A client for a Switch's farm at ip ("auto": the first Switch that answers a scan).</summary>
        internal static Client SwitchClient(string ip)
        {
            Log(ip == "auto" ? "Joining the Switch farm (looking for the Switch on the network)" : $"Joining the Switch farm at {ip}");
            SwitchLayout = true;
            Bridge.Start("--join", ip, "--bridge");
            return new PiaBridgeClient(DefaultPort);
        }

        /// <summary>A client for the PS4's farm (svbridge GoldHEN plugin): the bridge hubs this PC and a Switch
        /// onto it. Reuses the bridge FarmFinder started when the PS4 showed up, so a Switch stays connected.</summary>
        internal static Client Ps4Client()
        {
            Log("Joining the PS4 farm (on the PS4: Co-op > Host).");
            if (Bridge.Mode != "--ps4host")
                Bridge.Start("--ps4host", "--bridge");
            return new PiaBridgeClient(DefaultPort);
        }

        // The host's first message (the farmhand list) shows its layout: a PC hosting with this mod (or a
        // Switch) leaves modData out, a vanilla PC keeps it. Keep the layout that reads it to the exact end.
        private static void BeforeAvailableFarmhands(BinaryReader msg)
        {
            var s = msg.BaseStream;
            long start = s.Position;
            bool guess = SwitchLayout;
            foreach (bool layout in new[] { guess, !guess })
            {
                SwitchLayout = layout;
                bool ok = ReadsCleanly(msg);
                s.Position = start;
                if (ok)
                {
                    if (layout != guess)
                        Log(layout ? "This farm uses the Switch layout (host has this mod)." : "This farm uses the normal PC layout.");
                    return;
                }
            }
            SwitchLayout = guess;   // neither fits: let the game report its own error
        }

        private static bool ReadsCleanly(BinaryReader msg)
        {
            try
            {
                msg.ReadInt32(); msg.ReadInt32(); msg.ReadInt32();
                int count = msg.ReadByte();
                for (int i = 0; i < count; i++)
                    new NetFarmerRoot().ReadFull(msg, default(NetVersion));
                return msg.BaseStream.Position == msg.BaseStream.Length;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // Objects built for a Switch session leave modData out of their net fields.
        private static bool BeforeAddField(NetFields __instance, INetSerializable field, ref NetFields __result)
        {
            if (!SwitchLayout || field is not ModDataDictionary)
                return true;
            __result = __instance;
            return false;
        }
    }
}
