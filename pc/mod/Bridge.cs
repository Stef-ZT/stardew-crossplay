using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace SwitchBridge
{
    /// <summary>Runs bridge/sv_join.py (the Pia side) hidden next to the game; its output goes to bridge.log.</summary>
    internal static class Bridge
    {
        private static Process process;
        private static string modDir;
        private static ModConfig config;

        public static string LogPath => Path.Combine(modDir, "bridge.log");
        /// <summary>Host name + lobby key/value lines; sv_join.py puts them in the farm listing the Switch sees.</summary>
        public static string LobbyPath => Path.Combine(modDir, "bridge", "lobby.txt");

        public static void Init(string directory, ModConfig cfg)
        {
            modDir = directory;
            config = cfg;
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Stop();
        }

        /// <summary>The first argument of the running bridge ("--host", "--join", "--ps4host"); null when none runs.</summary>
        public static string Mode => process != null && !process.HasExited ? mode : null;
        private static string mode;

        public static void Start(params string[] args)
        {
            Stop();
            mode = args.Length > 0 ? args[0] : null;
            string bridgeDir = Path.Combine(modDir, "bridge");
            string bundled = Path.Combine(bridgeDir, "python", "python.exe");   // Windows: the Python shipped in the mod folder
            foreach (string exe in new[] { File.Exists(bundled) ? bundled : null, config.Python, "python", "py" }.Where(e => !string.IsNullOrWhiteSpace(e)).Distinct())
            {
                var info = new ProcessStartInfo(exe)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = bridgeDir,
                };
                info.ArgumentList.Add(Path.Combine(bridgeDir, "sv_join.py"));
                foreach (string a in args)
                    info.ArgumentList.Add(a);
                info.ArgumentList.Add("--log");
                info.ArgumentList.Add(LogPath);
                if (config.Debug)
                    info.ArgumentList.Add("--capture");
                try
                {
                    var started = Process.Start(info);
                    if (started == null)
                        continue;
                    process = started;
                    process.EnableRaisingEvents = true;
                    process.Exited += (_, _) => Stopped(started);
                    ModEntry.Log($"Bridge started ({exe} sv_join.py {string.Join(" ", args)}); log: {LogPath}");
                    return;
                }
                catch (Win32Exception)
                {
                    // not installed under this name: try the next one
                }
            }
            ModEntry.Error("Python was not found: bridge/python is missing from the mod folder (reinstall the mod), or on macOS/Linux install Python 3 and run  pip install cryptography zstandard");
        }

        public static void Stop()
        {
            var p = process;
            process = null;
            try
            {
                if (p != null && !p.HasExited)
                    p.Kill(entireProcessTree: true);   // "py" starts python as a child
            }
            catch (Exception) { }
        }

        // A bridge that ends on its own: show why (missing packages, no Switch found, ...).
        private static void Stopped(Process p)
        {
            if (p != process)
                return;   // we stopped it
            string tail = "";
            try
            {
                using var stream = new FileStream(LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var reader = new StreamReader(stream);
                tail = string.Join(Environment.NewLine, reader.ReadToEnd().Split('\n').Select(l => l.TrimEnd()).Where(l => l.Length > 0).TakeLast(6));
            }
            catch (Exception) { }
            ModEntry.Log($"The bridge stopped (exit code {p.ExitCode}). Last lines of bridge.log:{Environment.NewLine}{tail}");
        }
    }
}
