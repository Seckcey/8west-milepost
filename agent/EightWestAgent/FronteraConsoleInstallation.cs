using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using EightWest.FronteraLocal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Wire = EightWest.Agent.FronteraTunnelWire;

namespace EightWest.Agent
{
    // The programs that sessions which follow the Windows screen consist of, the Agent included. One signed file next to the Agent
    // names each of them with its digest, and they only count together. Without that file there are no such sessions.
    internal sealed class FronteraConsoleInstallation : IDisposable
    {
        internal const string Contract = "frontera-console-components-v1", Service = "EightWestFronteraPeer";
        internal const string ManifestName = "frontera-console.json", CatalogName = "frontera-console.cat";
        private const int LookMs = 1000;

        // Each with its only possible file name.
        private static readonly Dictionary<string, string> Files = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["agent"] = "EightWestAgent.exe", ["peer"] = "Frontera.Peer.exe", ["helper"] = "Frontera.Console.exe", ["verifier"] = "BouncyCastle.Cryptography.dll",
        };
        private static readonly Dictionary<string, string> FleetFiles = new Dictionary<string, string>(Files, StringComparer.Ordinal)
        {
            ["desktop"] = "Frontera.exe", ["index"] = "ui/index.html", ["main"] = "ui/main.js", ["style"] = "ui/style.css",
        };
        internal bool FleetSet => Volatile.Read(ref _verified)?.Digests.Count == FleetFiles.Count;
        private static readonly Dictionary<string, string> Protocols = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["tunnel"] = Wire.Protocol, ["peer_link"] = "FPL1", ["peer_control"] = "FPC1", ["helper_control"] = "FHC1", ["records"] = FronteraConsoleContract.Records,
        };

        // The questions to Windows. Tests have their own answers.
        internal interface ISystem
        {
            // The open file when nobody but an administrator could have put it there and the content is right. Otherwise null.
            FileStream Pin(string path, Func<Stream, bool> right);
            // This catalog is signed by us and vouches for exactly this open file.
            bool Vouched(string catalog, string path, FileStream open, byte[] digest);
            // The service of the media peer is set up as it has to be, for this image.
            bool ServiceReady(string image);
            // This Agent can check what the relay signs.
            bool VerifierReady();
        }

        // What was verified together, at one moment.
        private sealed class Verified
        {
            internal string Candidate, Stamp;
            internal Dictionary<string, string> Digests;
        }

        private readonly string _agent, _folder;
        private readonly ISystem _system;
        private readonly Timer _timer;
        private readonly object _reading = new object(); // While the files are read. Taken first.
        private readonly object _gate = new object();
        private long _breaks;
        private bool _readsFiles; // With _readStamp, how they looked when that began.
        private string _readStamp;
        private List<string> _seen; // What others saw while that was being found out.
        private Verified _verified;
        private string _refused; // How the files looked when they did not fit. Nothing is read again before that changes.

        internal FronteraConsoleInstallation(string agent, string folder, ISystem system = null, bool watch = true)
        {
            _agent = agent;
            _folder = folder;
            _system = system ?? new WindowsSystem();
            Look();
            if (watch) _timer = new Timer(_ => Look(), null, LookMs, LookMs);
        }

        internal static FronteraConsoleInstallation OfThisAgent()
            => new FronteraConsoleInstallation(FronteraInstalledImages.Agent, Path.GetDirectoryName(FronteraInstalledImages.Helper));

        internal static bool IsPresent => File.Exists(Path.Combine(Path.GetDirectoryName(FronteraInstalledImages.Helper), ManifestName));

        // The digest of the file that names them all, as long as every one of them is what it says. Otherwise null. Cheap.
        internal string Candidate => Volatile.Read(ref _verified)?.Candidate;
        internal string Peer => PathOf("peer");
        internal string Helper => PathOf("helper");
        // The program of exactly the approved installation, also when another one has been verified since.
        internal bool IsPeer(string approved, Stream image) => Fits("peer", approved, image);
        internal bool IsHelper(string approved, Stream image) => Fits("helper", approved, image);

        private string PathOf(string part) => part == "agent" ? _agent : Path.Combine(_folder, FleetFiles[part].Replace('/', Path.DirectorySeparatorChar));

        private bool Fits(string part, string approved, Stream image)
            => Volatile.Read(ref _verified) is Verified now && now.Candidate == approved && DigestOf(image) == now.Digests[part]
                && Volatile.Read(ref _verified)?.Candidate == approved; // Reading the program takes a while.

        private static string DigestOf(Stream content)
        {
            using (var sha = SHA256.Create()) return FronteraTunnelProof.Hex(sha.ComputeHash(content));
        }

        // Once a second, also while everything is being read again. Then the service and what the files look like still count at once.
        internal void Look()
        {
            string stamp;
            try { stamp = Stamp(); }
            catch (Exception) { stamp = null; }
            lock (_gate)
            {
                if (_seen != null) _seen.Add(stamp);
                else if (_readsFiles && _readStamp != stamp) _breaks++; // Also when they look right again before it ends.
                if (_verified != null && _verified.Stamp == stamp) return;
                if (_verified != null || stamp == null) // Whatever it is now, it is not what was verified. What is being read for that is void.
                {
                    Volatile.Write(ref _verified, null);
                    _breaks++;
                }
                if (stamp == null) _refused = null;
                if (stamp == _refused) return;
            }
            if (!Monitor.TryEnter(_reading)) return;
            try { Read(); }
            finally { Monitor.Exit(_reading); }
        }

        // Everything is read again, whatever the files look like. Before these sessions are offered, and before one begins. The digest
        // of what is installed right now, or null.
        internal string Qualify() { lock (_reading) return Read(); }

        private string Read()
        {
            long breaks;
            string candidate = null, stamp = null;
            lock (_gate)
            {
                breaks = _breaks;
                _seen = new List<string>();
                _refused = null; // That is being found out again.
            }
            Dictionary<string, string> digests = null;
            try { stamp = Stamp(); }
            catch (Exception) { /* Like a missing one. */ }
            lock (_gate)
            {
                if (_seen.Exists(other => other != stamp)) _breaks++;
                _seen = null;
                _readsFiles = true;
                _readStamp = stamp;
            }
            try
            {
                if (stamp != null) candidate = Verify(out digests);
                if (candidate != null && Stamp() != stamp) candidate = stamp = null;
            }
            catch (Exception) { candidate = null; }
            lock (_gate)
            {
                _readsFiles = false;
                if (breaks != _breaks) return null; // Something did not fit in the meantime. The next look begins again.
                Volatile.Write(ref _verified, candidate == null ? null : new Verified { Candidate = candidate, Digests = digests, Stamp = stamp });
                _refused = candidate == null ? stamp : null;
                return candidate;
            }
        }

        // Null when something is missing, or when the service or this Agent is not ready for these sessions.
        private string Stamp()
        {
            var lines = new List<string>();
            var names = _system is WindowsSystem ? FleetFiles.Keys : Files.Keys;
            foreach (var path in names.Select(PathOf).Concat(new[] { Path.Combine(_folder, ManifestName), Path.Combine(_folder, CatalogName) }))
            {
                var file = new FileInfo(path);
                if (!file.Exists) return null;
                lines.Add(file.Length + " " + file.LastWriteTimeUtc.Ticks + " " + file.CreationTimeUtc.Ticks);
            }
            return _system.ServiceReady(Peer) && _system.VerifierReady() ? string.Join("\n", lines) : null;
        }

        // The digest of the manifest when everything that it names is installed, unchanged and set up. Otherwise null.
        private string Verify(out Dictionary<string, string> digests)
        {
            digests = null;
            byte[] content = null;
            var path = Path.Combine(_folder, ManifestName);
            using (var manifest = _system.Pin(path, stream => (content = ReadAll(stream)) != null))
            {
                if (manifest == null || !TryReadManifest(content, out var named)) return null;
                if (_system is WindowsSystem && named.Count != FleetFiles.Count) return null;
                var digest = FronteraTunnelProof.Hash(content);
                if (!_system.Vouched(Path.Combine(_folder, CatalogName), path, manifest, digest)) return null;
                foreach (var part in named)
                    using (var file = _system.Pin(PathOf(part.Key), stream => DigestOf(stream) == part.Value))
                        if (file == null) return null;
                digests = named;
                return FronteraTunnelProof.Hex(digest);
            }
        }

        private static byte[] ReadAll(Stream stream)
        {
            if (stream.Length <= 0 || stream.Length > Wire.MaxBytes) return null;
            var content = new byte[(int)stream.Length];
            for (var done = 0; done < content.Length;)
            {
                var read = stream.Read(content, done, content.Length - done);
                if (read == 0) return null;
                done += read;
            }
            return content;
        }

        internal static bool TryReadManifest(byte[] content, out Dictionary<string, string> digests)
        {
            digests = null;
            if (!Wire.TryDecode(content, out var all) || !Wire.Exact(all, "contract", "payload", "components", "protocols")
                || !Equals(all["payload"], Wire.ConsolePayload)) return false;
            var parts = Equals(all["contract"], Contract) ? Files :
                Equals(all["contract"], "frontera-console-components-v2") ? FleetFiles : null;
            if (parts == null
                || !(all["components"] is Dictionary<string, object> components) || !Wire.Exact(components, parts.Keys.ToArray())
                || !(all["protocols"] is Dictionary<string, object> protocols) || !Wire.Exact(protocols, Protocols.Keys.ToArray())
                || Protocols.Any(it => !Equals(protocols[it.Key], it.Value))) return false;
            var read = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var name in parts)
            {
                if (!(components[name.Key] is Dictionary<string, object> part) || !Wire.Exact(part, "file", "sha256")
                    || !Equals(part["file"], name.Value) || !Wire.IsDigest(part["sha256"] as string)) return false;
                read.Add(name.Key, (string)part["sha256"]);
            }
            digests = read;
            return true;
        }

        public void Dispose() => _timer?.Dispose();

        private sealed class WindowsSystem : ISystem
        {
            public FileStream Pin(string path, Func<Stream, bool> right) => FronteraPeerWindows.PinReviewed(path, right);
            public bool Vouched(string catalog, string path, FileStream open, byte[] digest)
            {
                using (var pinned = FronteraPeerWindows.PinReviewed(catalog, _ => true))
                    return pinned != null && FronteraCatalog.Signer(catalog, path, open, digest) == FronteraCatalog.Publisher;
            }

            public bool VerifierReady() => FronteraStopSignatureVerifier.TryCreateInstalled(out _);

            public bool ServiceReady(string image)
            {
                using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var service = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Service))
                    return service != null && IsServiceReady(image, name => service.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
            }
        }

        // A process of its own, started only on demand, as LocalService with an identity of its own, with
        // the one privilege that every process has, and exactly this image.
        internal static bool IsServiceReady(string image, Func<string, object> setting)
            => Equals(setting("Type"), 0x10) && Equals(setting("Start"), 3) && Equals(setting("ServiceSidType"), 1)
                && setting("RequiredPrivileges") is string[] rights && rights.Length == 1 && rights[0] == "SeChangeNotifyPrivilege"
                && string.Equals(setting("ObjectName") as string, @"NT AUTHORITY\LocalService", StringComparison.OrdinalIgnoreCase)
                && string.Equals(setting("ImagePath") as string, "\"" + image + "\"", StringComparison.OrdinalIgnoreCase);
    }

    // A file that cannot carry a signature itself is vouched for by a signed Windows catalog that contains its digest.
    internal static class FronteraCatalog
    {
        internal const string Publisher = "8 West Ventures, LLC";

        // Whose valid signature is on the catalog that contains exactly this open file. Null when Windows does not say so.
        internal static string Signer(string catalog, string path, FileStream open, byte[] digest)
        {
            var hash = Marshal.AllocHGlobal(digest.Length);
            var member = new CatalogMember
            {
                Size = (uint)Marshal.SizeOf(typeof(CatalogMember)), Catalog = catalog, Tag = FronteraTunnelProof.Hex(digest).ToUpperInvariant(), Path = path,
                Handle = open.SafeFileHandle.DangerousGetHandle(), Hash = hash, HashBytes = (uint)digest.Length,
            };
            // The same choices as for the signed programs: the whole chain, revocation from what Windows already knows, nothing on screen.
            var data = new TrustData { Size = (uint)Marshal.SizeOf(typeof(TrustData)), UI = 2, Revocation = 1, Choice = 2, StateAction = 1, Flags = 0x3080, Member = Marshal.AllocHGlobal((int)member.Size) };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            var written = false;
            try
            {
                Marshal.Copy(digest, 0, hash, digest.Length);
                if (!CryptCATAdminAcquireContext2(out member.Admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0)) return null;
                Marshal.StructureToPtr(member, data.Member, false);
                written = true;
                if (WinVerifyTrust(new IntPtr(-1), ref action, ref data) != 0 || data.State == IntPtr.Zero) return null;
                var provider = WTHelperProvDataFromStateData(data.State);
                var signer = provider != IntPtr.Zero ? WTHelperGetProvSignerFromChain(provider, 0, false, 0) : IntPtr.Zero;
                var certificate = signer != IntPtr.Zero ? WTHelperGetProvCertFromChain(signer, 0) : IntPtr.Zero;
                var context = certificate != IntPtr.Zero ? Marshal.PtrToStructure<ProviderCertificate>(certificate).Context : IntPtr.Zero;
                if (context == IntPtr.Zero) return null;
                using (var leaf = new X509Certificate2(context)) return leaf.GetNameInfo(X509NameType.SimpleName, false);
            }
            finally
            {
                if (written)
                {
                    data.StateAction = 2;
                    WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                    Marshal.DestroyStructure<CatalogMember>(data.Member);
                }
                if (member.Admin != IntPtr.Zero) CryptCATAdminReleaseContext(member.Admin, 0);
                Marshal.FreeHGlobal(data.Member);
                Marshal.FreeHGlobal(hash);
                GC.KeepAlive(open);
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CatalogMember // WINTRUST_CATALOG_INFO
        {
            internal uint Size, Version;
            [MarshalAs(UnmanagedType.LPWStr)] internal string Catalog;
            [MarshalAs(UnmanagedType.LPWStr)] internal string Tag;
            [MarshalAs(UnmanagedType.LPWStr)] internal string Path;
            internal IntPtr Handle, Hash;
            internal uint HashBytes;
            internal IntPtr Context, Admin;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData // WINTRUST_DATA
        {
            internal uint Size;
            internal IntPtr Policy, Sip;
            internal uint UI, Revocation, Choice;
            internal IntPtr Member;
            internal uint StateAction;
            internal IntPtr State, Url;
            internal uint Flags, Context;
            internal IntPtr Signature;
        }
        [StructLayout(LayoutKind.Sequential)] private struct ProviderCertificate { internal uint Size; internal IntPtr Context; }

        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint signer, bool counter, uint index);
        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);
        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);
        [DllImport("wintrust.dll", ExactSpelling = true)] private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
    }
}
