using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using StardewValley;
using StardewValley.Network;

namespace SwitchBridge
{
    /// <summary>A game client whose transport is sv_join.py on localhost. Each frame on the socket is a
    /// little-endian int32 length, then one Stardew message exactly as OutgoingMessage.Write writes it
    /// (type byte, farmer id, skippable data); the bridge carries it over Pia to the Switch host.</summary>
    public class PiaBridgeClient : Client
    {
        private readonly int port;
        private readonly ConcurrentQueue<byte[]> inbox = new();
        private readonly object sendLock = new();
        private TcpClient tcp;
        private NetworkStream stream;
        private volatile bool closed;

        public PiaBridgeClient(int port)
        {
            this.port = port;
            serverName = "Switch";
        }

        protected override void connectImpl()
        {
            new Thread(ReadLoop) { IsBackground = true, Name = "StardewCrossplay reader" }.Start();
        }

        // The bridge was just started: give it up to 10 s to listen, then read frames until it closes.
        private void ReadLoop()
        {
            for (int attempt = 0; stream == null; attempt++)
            {
                try
                {
                    var client = new TcpClient { NoDelay = true };
                    client.Connect("127.0.0.1", port);
                    tcp = client;
                    stream = client.GetStream();
                    ModEntry.Log("Connected to the bridge; waiting for the Switch's farmhand list.");
                }
                catch (Exception ex)
                {
                    if (closed)
                        return;
                    if (attempt >= 50)
                    {
                        ModEntry.Error($"The bridge did not start ({ex.Message}). See {Bridge.LogPath}");
                        closed = true;
                        return;
                    }
                    Thread.Sleep(200);
                }
            }
            try
            {
                var reader = new BinaryReader(stream);
                while (true)
                {
                    int length = reader.ReadInt32();
                    inbox.Enqueue(reader.ReadBytes(length));
                }
            }
            catch (Exception ex)
            {
                if (!closed)
                    ModEntry.Log("The bridge closed the connection: " + ex.Message);
                closed = true;
            }
        }

        protected override void receiveMessagesImpl()
        {
            while (inbox.TryDequeue(out byte[] frame))
            {
                using var message = new IncomingMessage();
                using var reader = new BinaryReader(new MemoryStream(frame));
                message.Read(reader);
                bandwidthLogger?.RecordBytesDown(frame.Length);
                processIncomingMessage(message);
            }
            if (closed && !timedOut)
            {
                timedOut = true;
                pendingDisconnect = Multiplayer.DisconnectType.LidgrenDisconnect_Unknown;
            }
        }

        public override void sendMessage(OutgoingMessage message)
        {
            if (stream == null || closed)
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
                lock (sendLock)
                {
                    stream.Write(BitConverter.GetBytes(body.Length), 0, 4);
                    stream.Write(body, 0, body.Length);
                }
                bandwidthLogger?.RecordBytesUp(body.Length);
            }
            catch (Exception ex)
            {
                ModEntry.Log("Sending to the bridge failed: " + ex.Message);
                closed = true;
            }
        }

        public override void disconnect(bool neatly = true)
        {
            if (stream == null)
            {
                closed = true;   // still connecting: stop trying, and stop the bridge
                Bridge.Stop();
                return;
            }
            if (neatly && !closed)
                sendMessage(new OutgoingMessage(19, Game1.player));
            closed = true;
            try { tcp.Close(); } catch (Exception) { }
            connectionMessage = null;
        }

        public override string getUserID() => "";

        protected override string getHostUserName() => "Switch";
    }
}
