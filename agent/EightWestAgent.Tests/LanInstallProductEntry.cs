using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace EightWest.Agent.Tests
{
    internal static class LanInstallProductEntry
    {
        private const string Portal = "https://portal.example.test";
        private static readonly Regex SafeDetail = new Regex(@"\A(?:|in flight|smb win32 [0-9]+|credential rejected earlier|share path win32 [0-9]+|stage win32 [0-9]+|stage policy|staged hash mismatch|arguments|sched (?:connect|register|run|query) hr 0x[0-9A-Fa-f]{8}|task acl|task not started|task result 0x[0-9A-Fa-f]{8}|task missing|restart required|download failed|sender stopped|internal)\z");

        private sealed class RecordingSink : IProgressSink
        {
            internal readonly List<string> States = new List<string>();
            internal readonly string Address;
            internal readonly int JobId;
            internal RecordingSink(string address, int jobId) { Address = address; JobId = jobId; }
            public void Report(int jobId, TargetResult r)
            {
                if (jobId != JobId || r.Ip != Address || !Regex.IsMatch(r.State, @"\A(?:queued|checking|copying|starting|installing|installed|failed|skipped)\z"))
                    throw new InvalidDataException("Invalid progress row.");
                lock (States) States.Add(r.State);
            }
        }

        // The starter-only level substitutes a local fixture directory for the unavailable share.
        // Its source and destination are fixed by this invocation and cannot name another host.
        private sealed class LocalFixture : ShareSession, IShareIo
        {
            private readonly string _address, _source, _nonce;
            internal LocalFixture(string address, string source, string nonce)
            { _address = address; _source = source; _nonce = nonce; }

            public ShareSession Open(string address, char[] user, char[] pass)
            {
                if (address != _address) throw new InvalidOperationException("Invalid local fixture session.");
                return this;
            }

            internal override string AdminShareLocalPath() => Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            internal override StagedInstaller Stage(string sourcePath, string sha256, long bytes, Func<bool> giveUp)
            {
                if (sourcePath != _source || giveUp()) throw new InvalidOperationException("Invalid fixture copy.");
                string root = Path.Combine(AdminShareLocalPath(), "Temp");
                string folder = "milepost-" + _nonce;
                var staged = new StagedInstaller {
                    UncDirectory = Path.Combine(root, folder),
                    UncMsi = Path.Combine(root, folder, LanDeployStaging.PackageName),
                    RelativePath = Path.Combine("Temp", folder, LanDeployStaging.PackageName)
                };
                LanDeployer.RequireNewTargetDirectory(LanDeployer.CreateTargetDirectory(staged.UncDirectory));
                staged.DirectoryCreated = true;
                try
                {
                    if (!LanDeployer.IsTargetStagingPolicy(File.GetAttributes(staged.UncDirectory), Directory.GetAccessControl(staged.UncDirectory)))
                        throw new InvalidDataException("Invalid fixture folder policy.");
                    LanDeployStaging.MarkCreated(root, staged.UncDirectory, true, DateTime.UtcNow);
                    staged.MarkerCreated = true;
                    using (var source = new FileStream(_source, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var target = new FileStream(staged.UncMsi, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        staged.MsiCreated = true;
                        source.CopyTo(target);
                    }
                    using (var held = WindowsPackageUpdate.HoldFile(staged.UncMsi))
                        if (held.Length != bytes || LanDeployer.Sha256Of(held) != sha256) throw new InvalidDataException("Fixture copy mismatch.");
                    return staged;
                }
                catch { Cleanup(staged); throw; }
            }

            internal override bool Cleanup(StagedInstaller s) => s.DirectoryCreated &&
                LanDeployer.TryCleanupTargetStaging(s.UncDirectory, s.UncMsi, s.MsiCreated, s.MarkerCreated);
            public override void Dispose() { }
        }

        private sealed class DiagnosingStarter : IRemoteStarter
        {
            private readonly IRemoteStarter _inner;
            private readonly int _jobId;
            internal DiagnosingStarter(IRemoteStarter inner, int jobId) { _inner = inner; _jobId = jobId; }

            public RemoteSession Connect(string address, char[] user, char[] pass)
            {
                var inner = _inner.Connect(address, user, pass);
                return new DiagnosingSession(inner, _jobId, address,
                    user != null ? (char[])user.Clone() : null,
                    pass != null ? (char[])pass.Clone() : null);
            }
        }

        private sealed class DiagnosingSession : RemoteSession
        {
            private readonly RemoteSession _inner;
            private readonly int _jobId;
            private readonly string _address;
            private readonly char[] _user;
            private readonly char[] _pass;

            internal DiagnosingSession(RemoteSession inner, int jobId, string address, char[] user, char[] pass)
            {
                _inner = inner;
                _jobId = jobId;
                _address = address;
                _user = user;
                _pass = pass;
            }

            internal override string StartInstall(string msiexecPath, string arguments, DateTime endUtc)
            {
                try
                {
                    return _inner.StartInstall(msiexecPath, arguments, endUtc);
                }
                catch (RemoteStartException ex) when (ex.Detail == "task acl")
                {
                    string observed = ProbeTaskSddl(_jobId, _address, _user, _pass, msiexecPath);
                    string safe = (observed ?? "<null>").Replace("\r", " ").Replace("\n", " ");
                    Console.WriteLine("LAN-INSTALL-PRODUCT task-sddl " + safe);
                    throw;
                }
            }

            internal override StartState Poll(string taskId, out int taskResult) => _inner.Poll(taskId, out taskResult);
            internal override bool Remove(string taskId, bool stopFirst) => _inner.Remove(taskId, stopFirst);

            public override void Dispose()
            {
                if (_user != null) Array.Clear(_user, 0, _user.Length);
                if (_pass != null) Array.Clear(_pass, 0, _pass.Length);
                _inner.Dispose();
            }

            private static string ProbeTaskSddl(int jobId, string address, char[] user, char[] pass, string msiexecPath)
            {
                object service = null;
                object folder = null;
                object registered = null;
                string probeTask = RemoteTaskStarter.TaskName(jobId, Guid.NewGuid());
                try
                {
                    service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
                    if (user == null)
                    {
                        InvokeCom(service, "Connect", address, null, null, null);
                    }
                    else
                    {
                        RemoteTaskStarter.SplitAccount(user, out string acct, out string dom);
                        InvokeCom(service, "Connect", address, acct, dom, pass != null ? new string(pass) : null);
                    }
                    folder = InvokeCom(service, "GetFolder", @"\");
                    string probeXml = RemoteTaskStarter.BuildTaskXml(msiexecPath, "/?", DateTime.UtcNow.AddMinutes(5));
                    registered = InvokeCom(folder, "RegisterTask", probeTask, probeXml, 2, null, null, 5, RemoteTaskStarter.TaskSddl);
                    return InvokeCom(registered, "GetSecurityDescriptor", 4) as string;
                }
                catch (Exception ex)
                {
                    return "<probe-error:" + ex.GetBaseException().GetType().Name + ":0x" + ex.GetBaseException().HResult.ToString("X8", CultureInfo.InvariantCulture) + ">";
                }
                finally
                {
                    ReleaseCom(registered);
                    if (folder != null)
                    {
                        try { InvokeCom(folder, "DeleteTask", probeTask, 0); } catch { }
                    }
                    ReleaseCom(folder);
                    ReleaseCom(service);
                }
            }

            private static object InvokeCom(object target, string method, params object[] args) =>
                target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, args);

            private static void ReleaseCom(object value)
            {
                if (value != null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
            }
        }

        internal static int Run(string argsFile, bool expiry)
        {
            LanInstallPayload payload = null;
            var previous = Log.SinkForTests;
            try
            {
                Log.SinkForTests = (level, message) => { };
                if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
                    Environment.GetEnvironmentVariable("ImageOS") != "win22" || !Environment.Is64BitProcess)
                    throw new InvalidOperationException("Hosted runner required.");
                string temp = Path.GetFullPath(Environment.GetEnvironmentVariable("RUNNER_TEMP")).TrimEnd('\\');
                var file = new FileInfo(argsFile);
                var directory = file.Directory;
                if (!string.Equals(directory.Parent?.FullName, temp, StringComparison.OrdinalIgnoreCase)
                    || !Regex.IsMatch(directory.Name, @"\Amilepost-lan-product-[a-f0-9]{32}\z")
                    || file.Name != "request.json" || file.Length > 1024
                    || ((directory.Attributes | file.Attributes) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Invalid fixture request file.");

                var serializer = new JavaScriptSerializer();
                var args = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(file.FullName));
                var address = args["ip"] as string;
                var level = args["level"] as string;
                var variant = args["fixture"] as string;
                var nonce = args["nonce"] as string;
                var accountMode = args.ContainsKey("mode") && args["mode"] != null ? args["mode"] as string : "machine";
                var credAccount = args.ContainsKey("cred_user") ? args["cred_user"] as string : null;
                var credSecret = args.ContainsKey("cred_pass") ? args["cred_pass"] as string : null;
                if (!LanDeployer.TryNormalizeTarget(address, out var canonical) || address != canonical ||
                    !LanDeployer.SenderAddresses().Contains(address) || (level != "full" && level != "starter-only") ||
                    (variant != "ok" && variant != "fail" && variant != "core") || !Guid.TryParseExact(nonce, "N", out _) ||
                    (accountMode != "machine" && accountMode != "once" && accountMode != "stored") ||
                    !(args["job_id"] is int jobId) || jobId <= 0)
                    throw new InvalidDataException("Invalid runner fixture selection.");

                string path = Path.Combine(directory.FullName, variant + ".msi");
                using (var held = WindowsPackageUpdate.HoldFile(path))
                {
                    string product = variant == "ok" ? "{A65E3C2B-3857-4398-A9FC-C288BEC20756}" : "{C66BD9C7-604B-437D-A859-F1BD1073A258}";
                    string hash = LanDeployer.Sha256Of(held);
                    if (variant == "core")
                    {
                        if (expiry || accountMode != "machine" || hash != (string)args["core_sha256"] ||
                            WindowsPackageUpdate.Property(path, "ProductName") != "Milepost Agent" ||
                            WindowsPackageUpdate.Property(path, "MP_PACKAGE_LAYOUT") != "core-v2")
                            throw new InvalidDataException("Unexpected core fixture.");
                    }
                    else if (WindowsPackageUpdate.Property(path, "ProductName") != "Milepost LAN install test fixture" ||
                        !string.Equals(WindowsPackageUpdate.Property(path, "ProductCode"), product, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Unexpected fixture product.");
                    string token = "k1-" + Guid.NewGuid().ToString("N").Substring(0, 26);
                    var claim = new Dictionary<string, object>
                    {
                        ["targets"] = new[] { new { ip = address } },
                        ["account"] = new { mode = accountMode },
                        ["package"] = new { catalog_sha256 = hash, sha256 = hash, bytes = held.Length, version = Worker.Version },
                        ["enroll_token"] = token
                    };
                    if (accountMode != "machine")
                    {
                        claim["cred_user"] = credAccount;
                        claim["cred_pass"] = credSecret;
                    }
                    if (!LanInstallPayload.TryParse(serializer.Serialize(claim), Portal, out payload, out _))
                        throw new InvalidDataException("Invalid product claim.");
                    payload.JobId = jobId;
                    var starter = new RemoteTaskStarter(jobId);
                    var local = new LocalFixture(address, path, nonce);
                    if (expiry)
                    {
                        using (var session = starter.Connect(address, null, null))
                        {
                            var staged = local.Stage(path, hash, held.Length, () => false);
                            var root = local.AdminShareLocalPath();
                            var arguments = RemoteTaskStarter.BuildArguments(LanInstallStaging.LocalMsiPath(root, staged.RelativePath), token, Portal);
                            var endUtc = DateTime.UtcNow.AddSeconds(90);
                            var task = session.StartInstall(LanInstallStaging.SystemMsiexecPath(root), arguments, endUtc);
                            if (!Regex.IsMatch(task, @"\AMilepost install " + jobId.ToString(CultureInfo.InvariantCulture) + @"-[a-f0-9]{32}\z")
                                || session.Poll(task, out _) == StartState.Missing)
                                throw new InvalidDataException("Fixture task registration was not observed.");
                            // Leave this one registered. The parent observes expiry and owns final fixture cleanup.
                            Console.WriteLine("LAN-INSTALL-PRODUCT-RESULT " + serializer.Serialize(new {
                                task, end_unix = new DateTimeOffset(endUtc).ToUnixTimeSeconds()
                            }));
                        }
                        return 0;
                    }
                    var sink = new RecordingSink(address, jobId);
                    var deps = new LanInstallDeps {
                        Starter = new DiagnosingStarter(starter, jobId), Share = level == "full" ? (IShareIo)new LanInstallShare() : local, Sink = sink,
                        UtcNow = () => DateTime.UtcNow, Wait = (delay, stop) => !stop.WaitHandle.WaitOne(delay),
                        SenderAddresses = LanDeployer.SenderAddresses, Arp = LanInstallTargetCheck.ResolveMac,
                        Resolve = LanInstallTargetCheck.ResolveName,
                        Smb445Open = ip => ip == address && (level == "starter-only" || LanDeployer.TcpOpen(ip, 445, 1000)),
                        PortalUrl = Portal
                    };
                    var rows = LanInstaller.RunTargets(payload, path, deps, CancellationToken.None, deps.UtcNow());
                    var row = rows.Single();
                    if (row.Ip != address || !SafeDetail.IsMatch(row.Detail) || row.Detail.Length > 120 ||
                        !new[] { LanState.Installed, LanState.Failed, LanState.Skipped }.Contains(row.State) ||
                        !new[] { "none", "left", "done" }.Contains(row.Cleanup) ||
                        row.Reason != null && !typeof(LanReason).GetFields(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic)
                            .Any(f => Equals(f.GetRawConstantValue(), row.Reason)))
                        throw new InvalidDataException("Invalid result fields.");
                    var output = LanInstaller.BuildFinalOutput(rows, token, credAccount, credSecret);
                    var receipt = serializer.Deserialize<Dictionary<string, object>>(output);
                    // Print only fields from the validated target. Never echo unvalidated job output.
                    var wireRows = ((System.Collections.IList)receipt["targets"]).Cast<Dictionary<string, object>>().ToArray();
                    var expected = LanInstallProgress.BuildBody(jobId, row);
                    expected.Remove("job_id");
                    if (output.Contains(token) ||
                        (!string.IsNullOrEmpty(credAccount) && output.Contains(credAccount)) ||
                        (!string.IsNullOrEmpty(credSecret) && output.Contains(credSecret)) ||
                        receipt.Count != 2 || !Equals(receipt["v"], 1) || wireRows.Length != 1 ||
                        wireRows[0].Count != expected.Count || expected.Any(kv => !wireRows[0].TryGetValue(kv.Key, out var v) || !Equals(v, kv.Value)))
                        throw new InvalidDataException("Invalid fixture receipt.");
                    receipt.Add("states", sink.States.ToArray());
                    Console.WriteLine("LAN-INSTALL-PRODUCT-RESULT " + serializer.Serialize(receipt));
                    return 0;
                }
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("LAN-INSTALL-PRODUCT-ERROR " + e.GetType().Name + " 0x" + e.HResult.ToString("X8"));
                return 1;
            }
            finally { payload?.Clear(); Log.SinkForTests = previous; }
        }
    }
}
