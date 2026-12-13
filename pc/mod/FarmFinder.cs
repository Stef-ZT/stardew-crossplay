using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using HarmonyLib;
using StardewModdingAPI;
using StardewValley;
using StardewValley.Menus;

namespace SwitchBridge
{
    /// <summary>Console farms in Co-op > Join. At the title screen with no bridge running we start one in
    /// --ps4host mode (Python, which the firewall lets in; it drops the game process). It waits for a PS4
    /// hosting with the svbridge plugin (that farm goes to lobby.txt, deleted when the PS4 leaves) and scans
    /// for Switch farms every 3 s (switch_farms.txt). Each farm shows as a friend farm; picking one joins it
    /// like typing "ps4" or "switch:IP" in Join LAN Game.</summary>
    internal static class FarmFinder
    {
        private const string Prefix = "svbridge:";   // our slots' lobby: "svbridge:ps4", "svbridge:switch:IP"
        private static DateTime nextStart;

        private static readonly Type SlotType = AccessTools.Inner(typeof(CoopMenu), "FriendFarmSlot");
        private static readonly Type DataType = AccessTools.Inner(typeof(CoopMenu), "FriendFarmData");
        private static string FarmsPath => Path.Combine(Path.GetDirectoryName(Bridge.LobbyPath), "switch_farms.txt");

        public static void Patch(Harmony harmony)
        {
            harmony.Patch(AccessTools.Method(SlotType, "Activate"),
                prefix: new HarmonyMethod(typeof(FarmFinder), nameof(BeforeActivate)));
        }

        public static void Tick()
        {
            if (!Context.IsWorldReady && Bridge.Mode == null && DateTime.UtcNow >= nextStart)
            {
                nextStart = DateTime.UtcNow.AddSeconds(30);   // a bridge that dies (no Python) is retried slowly
                File.Delete(Bridge.LobbyPath);
                File.Delete(FarmsPath);
                Bridge.Start("--ps4host", "--bridge");
            }
            if (TitleMenu.subMenu is CoopMenu menu)
                ShowFarms(menu, Bridge.Mode == "--ps4host" ? ReadFarms() : new List<Farm>());
        }

        private record Farm(string Lobby, string Owner, string Name, int Type, int Days);

        private static List<Farm> ReadFarms()
        {
            var farms = new List<Farm>();
            try
            {
                string[] lines = File.ReadAllText(Bridge.LobbyPath).Replace("\r", "").Split('\n');   // owner, then key/value lines
                var v = new Dictionary<string, string>();
                for (int k = 1; k + 1 < lines.Length; k += 2)
                    v[lines[k]] = lines[k + 1];
                if (lines[0] == "PS4" && v.ContainsKey("farmName"))
                    farms.Add(new Farm(Prefix + "ps4", "[PS4] " + (v.GetValueOrDefault("ownerName") is { Length: > 0 } o ? o : "PS4"), v["farmName"], Int(v.GetValueOrDefault("farmType")), Int(v.GetValueOrDefault("date"))));
            }
            catch (IOException) { }
            try
            {
                foreach (string line in File.ReadAllLines(FarmsPath).Where(l => l.Trim().Length > 0))
                {
                    var j = JsonSerializer.Deserialize<Dictionary<string, string>>(line);
                    farms.Add(new Farm(Prefix + "switch:" + j["ip"], "[NSW] " + j["host"], j["farmName"], Int(j.GetValueOrDefault("farmType")), Int(j.GetValueOrDefault("date"))));
                }
            }
            catch (Exception e) when (e is IOException or JsonException or KeyNotFoundException) { }
            return farms;
        }

        private static int Int(string s) => int.TryParse(s, out int n) ? n : 0;

        private static string LobbyOf(object slot) =>
            SlotType.IsInstanceOfType(slot) ? DataType.GetField("Lobby").GetValue(SlotType.GetField("Farm").GetValue(slot)) as string : null;

        // Our slots in the Join tab follow the farms the bridge knows: added, updated, removed.
        private static void ShowFarms(CoopMenu menu, List<Farm> farms)
        {
            var slots = (IList)AccessTools.Field(typeof(LoadGameMenu), "menuSlots").GetValue(menu);
            if (slots == null)
                return;
            bool changed = false;
            foreach (object s in slots.Cast<object>().ToList())
            {
                string lobby = LobbyOf(s);
                if (lobby != null && lobby.StartsWith(Prefix) && !farms.Any(f => f.Lobby == lobby))
                {
                    slots.Remove(s);
                    changed = true;
                }
            }
            foreach (Farm f in farms)
            {
                object data = FarmData(f);
                object existing = slots.Cast<object>().FirstOrDefault(s => LobbyOf(s) == f.Lobby);
                if (existing != null)
                    SlotType.GetMethod("Update").Invoke(existing, new[] { data });
                else
                {
                    slots.Add(Activator.CreateInstance(SlotType, menu, data));
                    changed = true;
                    ModEntry.Log($"{f.Owner}'s farm '{f.Name}' is in Co-op > Join.");
                }
            }
            if (changed)
            {
                menu.UpdateButtons();
                AccessTools.Method(typeof(IClickableMenu), "populateClickableComponentList").Invoke(menu, null);
            }
        }

        private static object FarmData(Farm f)
        {
            object data = Activator.CreateInstance(DataType);
            DataType.GetField("Lobby").SetValue(data, f.Lobby);
            DataType.GetField("OwnerName").SetValue(data, f.Owner);
            DataType.GetField("FarmName").SetValue(data, f.Name);
            DataType.GetField("FarmType").SetValue(data, f.Type is >= 0 and <= 6 ? f.Type : 0);
            DataType.GetField("Date").SetValue(data, new WorldDate { TotalDays = Math.Max(f.Days, 0) });
            DataType.GetField("ProtocolVersion").SetValue(data, Multiplayer.protocolVersion);
            return data;
        }

        // Picking one of our farms: join through the bridge.
        private static bool BeforeActivate(object __instance)
        {
            string lobby = DataType.GetField("Lobby").GetValue(SlotType.GetField("Farm").GetValue(__instance)) as string;
            if (lobby == null || !lobby.StartsWith(Prefix))
                return true;
            string target = lobby.Substring(Prefix.Length);
            TitleMenu.subMenu = new FarmhandMenu(target == "ps4" ? ModEntry.Ps4Client() : ModEntry.SwitchClient(target.Substring("switch:".Length)));
            return false;
        }
    }
}
