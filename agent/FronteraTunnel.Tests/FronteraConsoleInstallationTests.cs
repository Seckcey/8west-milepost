using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Wire = EightWest.Agent.FronteraTunnelWire;

// The signed file that names the installed parts, see console-manifest.md of the packaging. Made-up files in a folder of their own,
// and Windows' own catalogs for the signature.
internal static class FronteraConsoleInstallationTests
{
    private static int _checks;

    internal static int RunPlayed()
    {
        _checks = 0;
        Contents();
        Parts(true);
        Service();
        return _checks;
    }

    internal static int Run()
    {
        _checks = 0;
        Contents();
        Parts();
        Service();
        Catalogs();
        return _checks;
    }

    private static void Check(bool passed, string what)
    {
        if (!passed) throw new InvalidOperationException("Frontera console installation: " + what);
        _checks++;
    }

    private static string Digest(byte[] content) { using (var sha = SHA256.Create()) return FronteraTunnelProof.Hex(sha.ComputeHash(content)); }
    private static byte[] Encode(object value) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(value));

    private static Dictionary<string, object> Manifest(Func<string, string> digest) => new Dictionary<string, object>
    {
        ["contract"] = "frontera-console-components-v1",
        ["payload"] = "frontera_console_v3",
        ["components"] = new Dictionary<string, object>
        {
            ["agent"] = Part("EightWestAgent.exe", digest), ["peer"] = Part("Frontera.Peer.exe", digest), ["helper"] = Part("Frontera.Console.exe", digest), ["verifier"] = Part("BouncyCastle.Cryptography.dll", digest),
        },
        ["protocols"] = new Dictionary<string, object> { ["tunnel"] = "frontera-staff-tunnel-v2", ["peer_link"] = "FPL1", ["peer_control"] = "FPC1", ["helper_control"] = "FHC1", ["records"] = "FC03" },
    };
    private static Dictionary<string, object> Part(string file, Func<string, string> digest) => new Dictionary<string, object> { ["file"] = file, ["sha256"] = digest(file) };

    private static void Contents()
    {
        string Any(string file) => Digest(Encoding.ASCII.GetBytes(file));
        bool Reads(object manifest) => FronteraConsoleInstallation.TryReadManifest(Encode(manifest), out _);
        Check(FronteraConsoleInstallation.TryReadManifest(Encode(Manifest(Any)), out var digests) && digests.Count == 4 && digests["peer"] == Any("Frontera.Peer.exe"), "the exact manifest");
        var legacy = Manifest(Any);
        legacy["payload"] = "frontera_console_v2";
        Check(!Reads(legacy), "mixed console payload");
        ((Dictionary<string, object>)legacy["protocols"])["records"] = "FC02";
        Check(!Reads(legacy), "legacy console set");
        Check(!Reads(Manifest(_ => Any("same"))), "no component alias");
        foreach (var name in Manifest(Any).Keys)
        {
            var less = Manifest(Any);
            less.Remove(name);
            Check(!Reads(less), "without " + name);
            var other = Manifest(Any);
            other[name] = "x";
            Check(!Reads(other), "with another " + name);
        }
        foreach (var group in new[] { "components", "protocols" })
            foreach (var name in ((Dictionary<string, object>)Manifest(Any)[group]).Keys)
            {
                var less = Manifest(Any);
                ((Dictionary<string, object>)less[group]).Remove(name);
                Check(!Reads(less), "without " + name);
                var other = Manifest(Any);
                ((Dictionary<string, object>)other[group])[name] = "x";
                Check(!Reads(other), "with another " + name);
                if (group == "protocols") continue;
                foreach (var change in new (string Field, object Value)[] { ("file", "Other.exe"), ("file", @"..\" + name), ("sha256", new string('0', 64)), ("sha256", Any("x").ToUpperInvariant()), ("sha256", "ab"), ("extra", 1) })
                {
                    var wrong = Manifest(Any);
                    ((Dictionary<string, object>)((Dictionary<string, object>)wrong[group])[name])[change.Field] = change.Value;
                    Check(!Reads(wrong), "with another " + change.Field + " of " + name);
                }
            }
        foreach (var group in new[] { null, "components", "protocols" })
        {
            var more = Manifest(Any);
            (group == null ? more : (Dictionary<string, object>)more[group])["extra"] = "x";
            Check(!Reads(more), "with anything else");
        }
        Check(!FronteraConsoleInstallation.TryReadManifest(Encoding.UTF8.GetPreamble().Concat(Encode(Manifest(Any))).ToArray(), out _) && !FronteraConsoleInstallation.TryReadManifest(null, out _)
            && !FronteraConsoleInstallation.TryReadManifest(Encode(Manifest(Any)).Concat(new byte[4096]).ToArray(), out _), "a file that is no such object, or far too long");
    }

    private sealed class Played : FronteraConsoleInstallation.ISystem
    {
        internal bool Signed = true, Service = true, Verifier = true;
        internal string Unsafe;
        internal int Looks;
        internal Action WhileReading, WhileLooking;
        public FileStream Pin(string path, Func<Stream, bool> right)
        {
            Looks++;
            WhileReading?.Invoke();
            if (Path.GetFileName(path) == Unsafe) return null;
            var open = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (right(open)) return open;
            open.Dispose();
            return null;
        }
        public bool Vouched(string catalog, string path, FileStream open, byte[] digest) => Signed && File.Exists(catalog) && Digest(File.ReadAllBytes(path)) == FronteraTunnelProof.Hex(digest);
        public bool VerifierReady() { WhileLooking?.Invoke(); return Verifier; } // After the files were looked at.
        public bool ServiceReady(string image) => Service && image.EndsWith(@"\Frontera\Frontera.Peer.exe", StringComparison.Ordinal);
    }

    private static void Parts(bool offline = false)
    {
        var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "frontera-parts-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var folder = Directory.CreateDirectory(Path.Combine(root, "Frontera")).FullName;
            string PathOf(string file) => file == "EightWestAgent.exe" ? Path.Combine(root, file) : Path.Combine(folder, file);
            var files = new[] { "EightWestAgent.exe", "Frontera.Peer.exe", "Frontera.Console.exe", "BouncyCastle.Cryptography.dll" };
            void Install()
            {
                foreach (var file in files) File.WriteAllText(PathOf(file), "synthetic " + file);
                File.WriteAllBytes(PathOf("frontera-console.json"), Encode(Manifest(file => Digest(File.ReadAllBytes(PathOf(file))))));
                File.WriteAllText(PathOf("frontera-console.cat"), "synthetic");
            }
            var played = new Played();
            FronteraConsoleInstallation Open() => new FronteraConsoleInstallation(PathOf(files[0]), folder, played, watch: false);

            Check(Open().Candidate == null && played.Looks == 0, "nothing is looked at while nothing is installed");
            Install();
            using (var all = Open())
            {
                var candidate = Digest(File.ReadAllBytes(PathOf("frontera-console.json")));
                Check(all.Candidate == candidate && all.Peer == PathOf("Frontera.Peer.exe") && all.Helper == PathOf("Frontera.Console.exe"), "all parts together have the digest of the file that names them");
                using (var peer = File.OpenRead(all.Peer)) Check(all.IsPeer(candidate, peer), "the peer is the peer");
                using (var peer = File.OpenRead(all.Peer)) Check(!all.IsHelper(candidate, peer), "and not the helper");
                var looks = played.Looks;
                for (var look = 0; look < 5; look++) all.Look();
                Check(played.Looks == looks && all.Candidate == candidate, "looking again reads nothing");
                foreach (var file in files.Concat(new[] { "frontera-console.json", "frontera-console.cat" }))
                {
                    var path = PathOf(file);
                    var content = File.ReadAllBytes(path);
                    var written = File.GetLastWriteTimeUtc(path);
                    if (!file.EndsWith(".cat", StringComparison.Ordinal))
                    {
                        File.WriteAllBytes(path, content.Select((b, at) => at == 12 ? (byte)(b ^ 1) : b).ToArray());
                        File.SetLastWriteTimeUtc(path, written.AddSeconds(2)); // Two writes can fall into the same moment of the clock.
                        all.Look();
                        Check(all.Candidate == null, "another " + file + " ends it");
                    }
                    File.Delete(path);
                    all.Look();
                    Check(all.Candidate == null, "so does a missing one");
                    File.WriteAllBytes(path, content);
                    all.Look();
                    Check(all.Candidate == candidate, "and the right one brings it back");
                }
                File.WriteAllText(PathOf("frontera-console.json"), File.ReadAllText(PathOf("frontera-console.json")) + " ");
                all.Look();
                Check(all.Candidate != null && all.Candidate != candidate, "the same parts under another file are another candidate");
                using (var peer = File.OpenRead(all.Peer)) Check(!all.IsPeer(candidate, peer), "and nothing of it starts for what was approved before");
                using (var peer = File.OpenRead(all.Peer)) Check(all.IsPeer(all.Candidate, peer), "only for itself");
                using (var helper = File.OpenRead(all.Helper)) Check(!all.IsHelper(candidate, helper) && !all.IsHelper(null, helper), "nor its helper");
            }
            Install();
            foreach (var broken in new (string What, Action<Played> Do)[] { ("without our signature", it => it.Signed = false), ("without its service", it => it.Service = false), ("while nothing signed can be checked", it => it.Verifier = false),
                ("with a manifest that others could change", it => it.Unsafe = "frontera-console.json"), ("with a program that others could change", it => it.Unsafe = "Frontera.Console.exe") })
            {
                played = new Played();
                broken.Do(played);
                using (var none = Open())
                {
                    Check(none.Candidate == null, broken.What);
                    using (var peer = File.OpenRead(none.Peer)) Check(!none.IsPeer(null, peer), "nothing counts as a part then");
                    var looks = played.Looks;
                    none.Look();
                    Check(played.Looks == looks, "the same files are not read again and again");
                    played.Signed = played.Service = played.Verifier = true;
                    played.Unsafe = null;
                    Check(none.Qualify() is string found && none.Candidate == found, "until somebody asks again");
                    broken.Do(played); // Afterwards, and no file looks any different.
                    if (!played.Service || !played.Verifier)
                    {
                        none.Look();
                        Check(none.Candidate == null, "noticed at the next look: " + broken.What);
                    }
                    Check(none.Qualify() == null && none.Candidate == null, "noticed before anything is offered or begins: " + broken.What);
                }
            }

            if (offline) return;
            // Everything is being read again, which takes a while. What does not fit meanwhile still ends it at once, and what was read
            // before that never brings it back.
            foreach (var what in new[] { "the service", "the signature check", "a file" })
                foreach (var back in new[] { false, true })
                {
                    played = new Played();
                    Install();
                    using (var all = Open())
                    using (var reading = new ManualResetEventSlim())
                    using (var go = new ManualResetEventSlim())
                    {
                        Check(all.Candidate != null, "ready");
                        var first = 0;
                        played.WhileReading = () => { if (Interlocked.Exchange(ref first, 1) == 0) { reading.Set(); Hold(go.Wait(5000)); } };
                        var slow = Task.Run(all.Qualify);
                        Check(reading.Wait(5000), "reading");
                        var path = PathOf("frontera-console.cat");
                        if (what == "the service") played.Service = false; else if (what == "the signature check") played.Verifier = false; else File.Delete(path);
                        all.Look();
                        Check(all.Candidate == null, what + " counts while the files are read");
                        if (back) { played.Service = played.Verifier = true; if (what == "a file") File.WriteAllText(path, "synthetic"); }
                        go.Set();
                        Check(slow.Wait(5000) && slow.Result == null && all.Candidate == null, "what was read across that is worth nothing: " + what);
                        all.Look();
                        Check(all.Candidate != null == back, "a new look decides");
                    }
                }

            // Nothing is verified yet. One file is replaced by another and then put back, while the files are read or just before that,
            // while it is found out how they look. It was never missing.
            foreach (var before in new[] { false, true })
            {
                played = new Played { Signed = false };
                Install();
                using (var all = Open())
                using (var reading = new ManualResetEventSlim())
                using (var go = new ManualResetEventSlim())
                {
                    Check(all.Candidate == null, "not yet");
                    played.Signed = true;
                    var first = 0;
                    Action wait = () => { if (Interlocked.Exchange(ref first, 1) == 0) { reading.Set(); Hold(go.Wait(5000)); } };
                    if (before) played.WhileLooking = wait; else played.WhileReading = wait;
                    var slow = Task.Run(all.Qualify);
                    Check(reading.Wait(5000), "reading");
                    var path = PathOf("frontera-console.cat");
                    var content = File.ReadAllBytes(path);
                    DateTime made = File.GetCreationTimeUtc(path), written = File.GetLastWriteTimeUtc(path);
                    File.WriteAllText(path, "something longer than before");
                    all.Look();
                    File.WriteAllBytes(path, content);
                    File.SetCreationTimeUtc(path, made);
                    File.SetLastWriteTimeUtc(path, written);
                    go.Set();
                    Check(slow.Wait(5000) && slow.Result == null && all.Candidate == null, "what was read across a change that somebody saw is worth nothing");
                    all.Look();
                    Check(all.Candidate != null, "the next look reads it again");
                }
            }

            // Another installation with the same programs is verified while one of them is being read.
            played = new Played();
            Install();
            using (var all = Open())
            {
                var approved = all.Candidate;
                var image = new Slow(File.ReadAllBytes(all.Peer), () =>
                {
                    File.WriteAllText(PathOf("frontera-console.json"), File.ReadAllText(PathOf("frontera-console.json")) + " ");
                    Check(all.Qualify() is string other && other != approved, "another one");
                });
                Check(!all.IsPeer(approved, image), "then it does not start for the one that was approved");
                using (var same = File.OpenRead(all.Peer)) Check(all.IsPeer(all.Candidate, same), "although it is the same program");
            }
        }
        finally { Directory.Delete(root, true); }
    }

    private sealed class Slow : MemoryStream
    {
        private Action _meanwhile;
        internal Slow(byte[] content, Action meanwhile) : base(content) { _meanwhile = meanwhile; }
        public override int Read(byte[] buffer, int offset, int count) { Interlocked.Exchange(ref _meanwhile, null)?.Invoke(); return base.Read(buffer, offset, count); }
    }

    private static void Hold(bool passed) { if (!passed) throw new TimeoutException(); }

    private static void Service()
    {
        const string image = @"C:\Program Files\8 West IT\Agent\Frontera\Frontera.Peer.exe";
        var right = new Dictionary<string, object> { ["Type"] = 0x10, ["Start"] = 3, ["ServiceSidType"] = 1, ["RequiredPrivileges"] = new[] { "SeChangeNotifyPrivilege" }, ["ObjectName"] = @"NT AUTHORITY\LocalService", ["ImagePath"] = "\"" + image + "\"" };
        bool Ready(Dictionary<string, object> settings) => FronteraConsoleInstallation.IsServiceReady(image, name => settings.TryGetValue(name, out var value) ? value : null);
        Check(Ready(right), "the service as it has to be");
        foreach (var change in new (string Name, object Value)[] { ("Type", 0x20), ("Start", 2), ("Start", 4), ("ServiceSidType", 3), ("ServiceSidType", 0), ("RequiredPrivileges", "SeChangeNotifyPrivilege"), ("RequiredPrivileges", new string[0]), ("RequiredPrivileges", new[] { "SeChangeNotifyPrivilege", "SeImpersonatePrivilege" }), ("ObjectName", "LocalSystem"), ("ImagePath", image), ("ImagePath", "\"" + image + "\" x"), ("ImagePath", "\"C:\\x.exe\"") })
            Check(!Ready(new Dictionary<string, object>(right) { [change.Name] = change.Value }), "another " + change.Name);
        foreach (var name in right.Keys) Check(!Ready(right.Where(it => it.Key != name).ToDictionary(it => it.Key, it => it.Value)), "without " + name);
    }

    // Windows vouches for many of its own files in exactly this way, so they show that the question is asked right.
    private static void Catalogs()
    {
        foreach (var path in Directory.GetFiles(Environment.SystemDirectory, "*.nls").Concat(Directory.GetFiles(Environment.SystemDirectory, "*.msc")).Take(40))
            using (var open = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] digest;
                using (var sha = SHA256.Create()) digest = sha.ComputeHash(open);
                var catalog = CatalogOf(digest);
                if (catalog == null) continue;
                var signer = FronteraCatalog.Signer(catalog, path, open, digest);
                Check(signer != null && signer.StartsWith("Microsoft Windows", StringComparison.Ordinal) && signer != FronteraCatalog.Publisher, "a catalog of Windows vouches for its file, and by name, not " + signer);
                digest[3] ^= 1;
                Check(FronteraCatalog.Signer(catalog, path, open, digest) == null, "but for no other content");
                digest[3] ^= 1;
                Check(FronteraCatalog.Signer(path, path, open, digest) == null && FronteraCatalog.Signer(catalog + ".none", path, open, digest) == null, "and what is no catalog vouches for nothing");
                return;
            }
        throw new InvalidOperationException("Frontera console installation: Windows has no catalog for any of its own files here.");
    }

    private static string CatalogOf(byte[] digest)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0)) return null;
        try
        {
            var found = CryptCATAdminEnumCatalogFromHash(admin, digest, (uint)digest.Length, 0, IntPtr.Zero);
            if (found == IntPtr.Zero) return null;
            var info = new CatalogInfo { Size = (uint)Marshal.SizeOf(typeof(CatalogInfo)) };
            var read = CryptCATCatalogInfoFromContext(found, ref info, 0);
            CryptCATAdminReleaseCatalogContext(admin, found, 0);
            return read ? info.Path : null;
        }
        finally { CryptCATAdminReleaseContext(admin, 0); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct CatalogInfo { internal uint Size; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string Path; }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);
    [DllImport("wintrust.dll")] private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
    [DllImport("wintrust.dll")] private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint size, uint flags, IntPtr previous);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] private static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CatalogInfo info, uint flags);
    [DllImport("wintrust.dll")] private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);
}
