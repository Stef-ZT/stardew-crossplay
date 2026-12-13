using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using StardewValley;
using StardewValley.Network;

namespace SwitchBridge
{
    /// <summary>The co-op host's door for console guests: sv_join.py connects here once per guest (the
    /// Switch over Pia, the PS4 through its GoldHEN plugin). Frames both ways are an int32 LE length +
    /// OutgoingMessage.Write bytes. Mirrors LidgrenServer: farmhand list on connect, type 2 = farmhand
    /// request, then normal traffic. Any number of guests, up to the farm's cabins.</summary>
    public class PiaBridgeServer : Server
    {
        public const int Port = 24644;
        private readonly IGameServer game;
        private readonly List<Guest> guests = new();
        private TcpListener listener;
        private int nextId;
        private readonly Dictionary<string, string> lobby = new();

        private class Guest
        {
            public string Id;
            public TcpClient Tcp;
            public NetworkStream Stream;
            public readonly ConcurrentQueue<byte[]> Inbox = new();
            public readonly object SendLock = new();
            public volatile bool Lost;
            public bool Introduced;
            public long Peer;   // the guest farmer's id once the host accepted its farmhand; 0 before
            public string SentName;   // the name over its head the other players were last told
        }

        public PiaBridgeServer(IGameServer game) : base(game) => this.game = game;

        public override int connectionsCount => guests.Count;

        public override void initialize()
        {
            try
            {
                listener = new TcpListener(IPAddress.Loopback, Port);
                listener.Start();
                File.Delete(Bridge.LobbyPath);   // a previous farm's name must not show before setLobbyData runs
                ModEntry.Log("Hosting for the Switch: on the Switch, Co-op > Join and pick this farm.");
                Bridge.Start("--host", "--bridge");
            }
            catch (Exception ex)
            {
                ModEntry.Log($"Can't listen for the Switch bridge on port {Port}: {ex.Message}");
                listener = null;
            }
        }

        public override void stopServer()
        {
            Bridge.Stop();
            foreach (Guest g in guests.ToList())
                Drop(g);
            listener?.Stop();
            listener = null;
        }

        public override bool connected() => listener != null;

        public override void receiveMessages()
        {
            if (listener == null)
                return;
            while (listener.Pending())
            {
                var g = new Guest { Id = "console" + ++nextId, Tcp = listener.AcceptTcpClient() };
                g.Tcp.NoDelay = true;
                g.Stream = g.Tcp.GetStream();
                guests.Add(g);
                new Thread(() => ReadLoop(g)) { IsBackground = true, Name = "StardewCrossplay reader " + g.Id }.Start();
                ModEntry.Log($"A console guest arrived through the bridge ({g.Id}); sending it the farmhand list.");
                onConnect(g.Id);
            }
            foreach (Guest g in guests.ToList())
                Pump(g);
        }

        private void Pump(Guest g)
        {
            if (!g.Introduced)
            {
                g.Introduced = true;
                if (!game.whenGameAvailable(() => game.sendAvailableFarmhands("", g.Id, m => Send(g, m)), () => Game1.gameMode != 6))
                    Send(g, new OutgoingMessage(11, Game1.player, "Strings\\UI:Client_WaitForHostLoad"));
            }
            while (g.Inbox.TryDequeue(out byte[] frame))
            {
                using var message = new IncomingMessage();
                using var reader = new BinaryReader(new MemoryStream(frame));
                message.Read(reader);
                bandwidthLogger?.RecordBytesDown(frame.Length);
                if (g.Peer != 0 && message.FarmerID == g.Peer)
                    game.processIncomingMessage(message);
                else if (message.MessageType == 2)
                {
                    var multiplayer = (Multiplayer)HarmonyLib.AccessTools.Field(typeof(Game1), "multiplayer").GetValue(null);
                    NetFarmerRoot farmer = multiplayer.readFarmer(message.Reader);
                    game.checkFarmhandRequest("", g.Id, farmer, m => Send(g, m), () =>
                    {
                        g.Peer = farmer.Value.UniqueMultiplayerID;
                        ModEntry.Log($"A console player joined the farm ({g.Id}).");   // Name is still empty at this point
                    });
                }
            }
            if (g.Peer != 0 && UserName(g.Peer) is { Length: > 0 } name && name != g.SentName)
            {
                // the character's name arrives after the join: tell the other players (the game's own
                // broadcastUserName returns early on a host)
                g.SentName = name;
                foreach (long other in Game1.otherFarmers.Keys.Where(id => id != g.Peer).ToList())
                    Game1.server.sendMessage(other, 16, Game1.serverHost.Value, g.Peer, name);
            }
            if (g.Lost)
                Drop(g);
        }

        private static string UserName(long farmerId) => Game1.GetPlayer(farmerId)?.Name ?? "";

        private static void ReadLoop(Guest g)
        {
            try
            {
                var reader = new BinaryReader(g.Stream);
                while (true)
                {
                    int length = reader.ReadInt32();
                    g.Inbox.Enqueue(reader.ReadBytes(length));
                }
            }
            catch (Exception)
            {
                g.Lost = true;
            }
        }

        private void Send(Guest g, OutgoingMessage message)
        {
            if (g.Stream == null || g.Lost)
                return;
            byte[] body;
            using (var buffer = new MemoryStream())
            {
                using (var writer = new BinaryWriter(buffer))
                    message.Write(writer);
                body = buffer.ToArray();
            }
            try
            {
                lock (g.SendLock)
                {
                    g.Stream.Write(BitConverter.GetBytes(body.Length), 0, 4);
                    g.Stream.Write(body, 0, body.Length);
                }
                bandwidthLogger?.RecordBytesUp(body.Length);
            }
            catch (Exception)
            {
                g.Lost = true;
            }
        }

        private void Drop(Guest g)
        {
            if (!guests.Remove(g))
                return;
            try { g.Tcp.Close(); } catch (Exception) { }
            g.Stream = null;
            ModEntry.Log($"A console guest left the farm ({g.Id}).");
            onDisconnect(g.Id);
            if (g.Peer != 0)
                playerDisconnected(g.Peer);
        }

        private Guest ByPeer(long farmerId) => farmerId == 0 ? null : guests.FirstOrDefault(g => g.Peer == farmerId);

        public override void sendMessage(long peerId, OutgoingMessage message)
        {
            Guest g = ByPeer(peerId);
            if (g != null)
                Send(g, message);
        }

        public override void kick(long disconnectee)
        {
            Guest g = ByPeer(disconnectee);
            if (g != null)
                Drop(g);
        }

        public override bool isConnectionActive(string connectionId) => guests.Any(g => g.Id == connectionId);
        public override string getUserName(long farmerId) => ByPeer(farmerId) != null ? UserName(farmerId) : null;   // the character's name
        public override string getUserId(long farmerId) => ByPeer(farmerId)?.Id;
        public override float getPingToClient(long farmerId) => ByPeer(farmerId) != null ? 50f : -1f;
        public override void setPrivacy(ServerPrivacy privacy) { }
        public override void setLobbyData(string key, string value)
        {
            lobby[key] = value ?? "";
            var lines = new[] { Game1.player?.Name ?? "" }.Concat(lobby.SelectMany(kv => new[] { kv.Key, kv.Value }))
                .Select(l => l.Replace('\n', ' '));
            try { File.WriteAllText(Bridge.LobbyPath, string.Join("\n", lines)); }
            catch (IOException ex) { ModEntry.Log($"Can't write {Bridge.LobbyPath}: {ex.Message}"); }
        }
    }
}
