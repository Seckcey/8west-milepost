using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;

internal static partial class Program
{
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    private static readonly Dictionary<string, object> Fixture = Decode(File.ReadAllBytes(
        Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixtures", "wire.json")));
    private static int _checks;
    private static readonly Dictionary<string, string> Requests = new Dictionary<string, string>();

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 3 && args[0] == "--direct-peer")
            {
                Console.WriteLine($"Native and Agent agreed on five signed traces in {VerifyPeer(args[1], args[2])} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--direct-offline")
            {
                Console.WriteLine($"Played observations passed {FronteraConsoleObserverTests.RunPlayed()} checks");
                Console.WriteLine($"Played screens and key accounting passed {FronteraConsoleScreensTests.RunPlayed()} checks");
                Console.WriteLine($"Played safety passed {FronteraConsoleSafetyTests.Run()} checks");
                Console.WriteLine($"Played pages passed {FronteraConsoleCaptureTests.Run()} checks");
                Console.WriteLine($"Peer control records passed {FronteraPeerControlTests.RunPlayed()} checks");
                Console.WriteLine($"FC03 admission and evidence passed {PlayedDirect()} checks");
                Console.WriteLine($"Played installation and service passed {FronteraConsoleInstallationTests.RunPlayed()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-idle")
            {
                TestConsoleIdle();
                return 0;
            }
            if (args.Length == 1 && args[0] == "--station-shutdown")
            {
                TestStationShutdown();
                return 0;
            }
            if (args.Length == 1 && args[0] == "--station-race")
            {
                RaceStations();
                return 0;
            }
            if (args.Length == 1 && args[0] == "--local-channel")
            {
                Console.WriteLine($"Frontera local channel passed {LocalChannelTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--foreground")
            {
                Console.WriteLine($"Frontera tunnel foreground passed {FronteraTunnelForegroundTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--run")
            {
                Console.WriteLine($"Frontera tunnel run passed {TestRunOwner()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-wire")
            {
                Console.WriteLine($"Frontera console wire passed {TestConsoleWire()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-installation")
            {
                Console.WriteLine($"Frontera console installation passed {FronteraConsoleInstallationTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--media")
            {
                Console.WriteLine($"Frontera media protocol passed {FronteraMediaProtocolTests.Run()} checks");
                return 0;
            }
            if (args.Length == 3 && args[0] == "--console-attempt")
            {
                Console.WriteLine($"Frontera console attempt passed {TestConsoleAttempts(args[1], int.Parse(args[2]))} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-attempt")
            {
                Console.WriteLine($"Frontera console attempt passed {TestConsoleAttempts()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--readiness")
            {
                Console.WriteLine($"Frontera readiness passed {FronteraReadinessTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-screens")
            {
                Console.WriteLine($"Frontera console screens passed {FronteraConsoleScreensTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--peer-control")
            {
                Console.WriteLine($"Frontera peer control passed {FronteraPeerControlTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--pause")
            {
                Console.WriteLine($"Frontera pause passed {FronteraPauseTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-contract")
            {
                Console.WriteLine($"Frontera console contract passed {FronteraConsoleContractTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-observation")
            {
                Console.WriteLine($"Frontera console observation passed {FronteraConsoleObserverTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-safety")
            {
                Console.WriteLine($"Frontera console safety passed {FronteraConsoleSafetyTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-capture")
            {
                Console.WriteLine($"Frontera console capture passed {FronteraConsoleCaptureTests.Run()} checks");
                return 0;
            }
            if (args.Length == 1 && args[0] == "--console-observation-live")
            {
                FronteraConsoleObserverTests.Live();
                return 0;
            }
            if (args.Length == 0)
            {
                TestConsoleRetryAndExpiry();
                TestConsoleIdle();
            }
            TestEpochClock();
            TestConsoleReports();
            TestBlockedConsoleReport(withdrawFirst: false);
            TestBlockedConsoleReport(withdrawFirst: true);
            TestConsoleConnectionGroup();
            TestOfferAndJson();
            TestEndpointAndBodies();
            TestVectors();
            TestCapacity();
            TestSupportReceipt();
            var proof = TestCng();
            if (args.Length == 1 && args[0] == "--emit-cng") Console.WriteLine(Json.Serialize(proof));
            else if (args.Length == 1 && args[0] == "--emit-requests") Console.WriteLine(Json.Serialize(Requests));
            else
            {
                Console.WriteLine($"Frontera tunnel stage 1 passed {_checks} checks");
                TestStationShutdown();
                Console.WriteLine($"Frontera tunnel foreground passed {FronteraTunnelForegroundTests.Run()} checks");
                Console.WriteLine($"Frontera tunnel run passed {TestRunOwner()} checks");
                Console.WriteLine($"Frontera console wire passed {TestConsoleWire()} checks");
                Console.WriteLine($"Frontera console installation passed {FronteraConsoleInstallationTests.Run()} checks");
                Console.WriteLine($"Frontera local channel passed {LocalChannelTests.Run()} checks");
                Console.WriteLine($"Frontera media protocol passed {FronteraMediaProtocolTests.Run()} checks");
                Console.WriteLine($"Frontera pause passed {FronteraPauseTests.Run()} checks");
                Console.WriteLine($"Frontera peer control passed {FronteraPeerControlTests.Run()} checks");
                Console.WriteLine($"Frontera readiness passed {FronteraReadinessTests.Run()} checks");
                Console.WriteLine($"Frontera console attempt passed {TestConsoleAttempts()} checks");
                Console.WriteLine($"Frontera console screens passed {FronteraConsoleScreensTests.Run()} checks");
                Console.WriteLine($"Frontera console contract passed {FronteraConsoleContractTests.Run()} checks");
                Console.WriteLine($"Frontera console observation passed {FronteraConsoleObserverTests.Run()} checks");
                Console.WriteLine($"Frontera console safety passed {FronteraConsoleSafetyTests.Run()} checks");
                Console.WriteLine($"Frontera console capture passed {FronteraConsoleCaptureTests.Run()} checks");
            }
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
    }

    private static void TestConsoleConnectionGroup()
    {
        // Hold the diagnostic before TLS negotiation. Both clients retain their
        // normal certificate checks. No HTTP body or credential can reach the fixture.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var uri = new Uri("https://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + "/");
            Check(FronteraTunnelOffer.TryRead(Heartbeat(Int("generation"), 90), uri.AbsoluteUri,
                Text("bearer"), Int("agent"), 1, out var offer), "loopback diagnostic offer");
            var point = ServicePointManager.FindServicePoint(uri);
            var previous = point.ConnectionLimit;
            point.ConnectionLimit = 1;
            using (var host = new FronteraInstalledForeground(() => 100, () => false))
            {
                var run = new WorkerFronteraRun(host, () => offer, () => new FronteraTunnelRunTime(100, 1800000000000),
                    null, null, readConsole: () => FronteraTunnelWindows.ConsoleState.Locked);
                var ordinary = (HttpWebRequest)WebRequest.Create(uri);
                ordinary.Timeout = 3000;
                var first = listener.AcceptTcpClientAsync();
                Task control = null;
                run.Start();
                try
                {
                    Check(first.Wait(3500), "real console report reached the stalled loopback socket");
                    using (var stalled = first.Result)
                    {
                        var second = listener.AcceptTcpClientAsync();
                        control = Task.Run(() => {
                            try { using (ordinary.GetResponse()) { } }
                            catch (WebException) { /* The fixture deliberately does not negotiate TLS. */ }
                        });
                        Check(second.Wait(1500), "a stalled lock report must leave the ordinary connection group free");
                        using (second.Result)
                        {
                            var stop = Task.Run(async () => { run.Stop(); await run.Completion.ConfigureAwait(false); });
                            Check(stop.Wait(1500) && !run.HadUnconfirmedStopCleanup, "Stop stays independent of the real request");
                        }
                    }
                }
                finally
                {
                    run.Stop();
                    ordinary.Abort();
                    control?.Wait(3500);
                    point.ConnectionLimit = previous;
                }
            }
        }
        finally { listener.Stop(); }
    }

    private static void TestBlockedConsoleReport(bool withdrawFirst)
    {
        using (var host = new FronteraInstalledForeground(() => 100, () => false))
        using (var entered = new ManualResetEventSlim())
        using (var cancel = new ManualResetEventSlim())
        using (var release = new ManualResetEventSlim())
        using (var finished = new ManualResetEventSlim())
        {
            var current = Offer();
            var calls = 0;
            Func<bool> stillCurrent = null;
            var run = new WorkerFronteraRun(host, () => Volatile.Read(ref current),
                () => new FronteraTunnelRunTime(100, 1800000000000), null, null,
                readConsole: () => FronteraTunnelWindows.ConsoleState.Locked,
                reportLocked: (offer, token, allowed) => {
                    Interlocked.Increment(ref calls);
                    stillCurrent = allowed;
                    try
                    {
                        using (token.Register(() => { cancel.Set(); release.Wait(10000); }))
                        {
                            entered.Set();
                            release.Wait(10000);
                        }
                    }
                    finally { finished.Set(); }
                });
            run.Start();
            try
            {
                Check(entered.Wait(5000) && stillCurrent(), "observer starts a current diagnostic");
                var burst = Task.Run(() => { for (int i = 0; i < 1000; i++) run.Signal(); });
                Check(burst.Wait(2000) && Volatile.Read(ref calls) == 1,
                    "a blocked status report cannot block callbacks or spawn concurrent reports");
                if (withdrawFirst)
                {
                    Volatile.Write(ref current, null);
                    Check(!stillCurrent(), "withdrawal prevents dispatch even in a blocked observer");
                }
                var stop = Task.Run(run.Stop);
                Check(cancel.Wait(3000), "Stop initiates diagnostic cancellation");
                Check(stop.Wait(1500) && run.Completion.Wait(1500) && !finished.IsSet,
                    "a blocked HTTP cancellation cannot delay Stop or scheduler completion");
                Check(!stillCurrent() && calls == 1 && !run.HadUnconfirmedStopCleanup,
                    "no retry or fabricated media outcome from the observer");
            }
            finally
            {
                release.Set();
                run.Stop();
                Check(finished.Wait(5000) && run.Completion.Wait(5000), "observer and scheduler leave the fixture");
            }
        }
    }

    private static void TestConsoleReports()
    {
        Check(FronteraTunnelWindows.ClassifyConsole(3, 3, 0, 0, 3) == FronteraTunnelWindows.ConsoleState.Locked,
            "only the active physical console can report a lock");
        Check(FronteraTunnelWindows.ClassifyConsole(3, 3, 0, 1, 3) == FronteraTunnelWindows.ConsoleState.Unlocked,
            "only the active unlocked console passes the helper check");
        foreach (var state in new[] {
            FronteraTunnelWindows.ClassifyConsole(3, 3, 0, -1, 3),
            FronteraTunnelWindows.ClassifyConsole(3, 3, 0, 2, 3),
            FronteraTunnelWindows.ClassifyConsole(3, 3, 4, 0, 3),
            FronteraTunnelWindows.ClassifyConsole(0, 0, 0, 0, 0),
            FronteraTunnelWindows.ClassifyConsole(uint.MaxValue, -1, 0, 0, uint.MaxValue),
            FronteraTunnelWindows.ClassifyConsole(3, 4, 0, 1, 3),
            FronteraTunnelWindows.ClassifyConsole(3, 3, 0, 0, 4) })
            Check(state == FronteraTunnelWindows.ConsoleState.Unknown, "ambiguous state cannot announce lock or readiness");

        var pulse = new FronteraWake();
        for (int i = 0; i < 1000; i++) pulse.Signal();
        Check(pulse.WaitAsync(0).Result && !pulse.WaitAsync(0).Result, "a burst retains one wake before a wait");
        var waiting = pulse.WaitAsync(Timeout.Infinite);
        pulse.Signal();
        Check(waiting.Wait(3000) && waiting.Result, "an already parked consumer wakes");
        var reports = new FronteraConsoleMonitor();
        var offer = Offer().BindEpoch(null);
        Check(!reports.Due(null, 1, true) && !reports.Due(offer, 1, false), "no authority or unlocked");
        Check(reports.Due(offer, 2, true) && !reports.Due(offer, 6001, true)
            && reports.Due(offer, 6002, true), "report transitions once, then refresh with bounded frequency");
        Check(reports.NextCheck(6002) == 6000 && !reports.Due(offer, 11999, true)
            && reports.NextCheck(11999) == 3 && reports.NextCheck(12007) == 1,
            "duplicate signals and slow replies cannot push a locked refresh past its deadline");
        Check(!reports.Due(offer, 12008, false) && reports.NextCheck(12008) == 1000
            && reports.Due(offer, 12009, true), "regular fallback and rapid relock report immediately");
        Check(!reports.Due(Offer(12010).BindEpoch(offer), 12010, true)
            && reports.Due(Offer(12011).BindEpoch(null), 12011, true),
            "a refreshed offer preserves the timer and a new authorization can report independently");
        Check(!reports.Due(offer, 90001, true), "expired offer is silent");
        var message = Decode(FronteraTunnelWire.Request.Locked(offer).CopyBody());
        Check(message.Count == 3 && Equals(message["op"], "console_locked")
            && Equals(message["protocol"], FronteraTunnelWire.Protocol)
            && Equals(message["generation"], offer.Generation), "lock notice has no user, target, key, or credential fields");
    }

    private static void TestOfferAndJson()
    {
        var offer = Offer();
        Check(offer.Origin == Text("viewer") && offer.Generation == Int("generation") && offer.Generation > (1L << 53),
            "the valid heartbeat preserves its exact origin and 60-bit integer");
        Check(OfferIsAccepted(FronteraTunnelOffer.MaxGeneration), "inclusive generation upper bound");
        foreach (var bad in new object[] { 0, -1, FronteraTunnelOffer.MaxGeneration + 1, "42", 42.0, 42m, true })
            Check(!OfferIsAccepted(bad), "rejected noninteger or out-of-range generation");
        Check(!OfferIsAccepted(1, 89) && !OfferIsAccepted(1, "90"), "strict ttl");
        Check(!OfferIsAccepted(1, 90, "frontera-session-v1"), "legacy heartbeat ignored");
        Check(!OfferIsAccepted(1, 90, FronteraTunnelWire.Protocol, "http://viewer.frontera.test"), "insecure origin ignored");
        Check(!OfferIsAccepted(1, 90, FronteraTunnelWire.Protocol, Text("viewer") + "/api"), "nonroot origin ignored");
        Check(!FronteraTunnelOffer.TryRead(Heartbeat(Int("generation"), 90), Text("viewer"), "wrong\nbearer", Int("agent"), 0, out _),
            "header injection rejected");
        Check(!FronteraTunnelOffer.TryRead(Heartbeat(Int("generation"), 90), Text("viewer"), Text("bearer"), Int("agent") + 1, 0, out _),
            "configured agent ID required");
        var extra = Heartbeat(Int("generation"), 90);
        ((Dictionary<string, object>)extra["frontera"])["assigned_enabled"] = false;
        Check(!FronteraTunnelOffer.TryRead(extra, Text("viewer"), Text("bearer"), Int("agent"), 0, out _),
            "unexpected offer member rejected");
        Check(offer.IsCurrent(Offer(2), 90_001) && !offer.IsCurrent(Offer(2), 90_002)
            && !offer.IsCurrent(Offer(2), 1) && !offer.IsCurrent(Offer(2, "new-bearer"), 3)
            && !offer.IsCurrent(null, 4), "matching refresh, expiry, clock rollback, rotation and removal");
        Check(offer.MatchesCredential(Text("viewer") + "/", Text("bearer"), Int("agent")), "exact credential snapshot");
        Check(!offer.MatchesCredential("https://another.frontera.test", Text("bearer"), Int("agent")), "origin change");

        foreach (var invalid in new[]
        {
            "{\"name\":1,\"name\":2}", "{\"name\":1,\"n\\u0061me\":2}", "{\"a\":{\"z\":1,\"z\":2}}",
            "{\"a\":\"\\uD800\"}", "{\"a\":\"\\uDC00\"}", "{\"a\\u0000\":1}", "{\"a\":\"raw\nline\"}",
            "{\"a\":-01}", "{\"a\":01}", "{\"a\":1.0}", "{\"a\":1e0}", "{\"a\":9223372036854775808}",
            "{\"a\":\u00a01}", "{\"a\":[1]}", "[{}]", "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{}}}}}}}}",
            "{\"a\":0}{}", "{\"a\":true,}", "{'a':1}", "{\"a\":",
        })
            Check(!FronteraTunnelWire.TryDecode(Encoding.UTF8.GetBytes(invalid), out _), "reject malformed or ambiguous JSON");
        Check(!FronteraTunnelWire.TryDecode(new byte[] { 123, 34, 0xff, 34, 58, 49, 125 }, out _), "invalid UTF-8");
        Check(!FronteraTunnelWire.TryDecode(new byte[] { 0xef, 0xbb, 0xbf, 123, 125 }, out _), "no BOM");
        var good = Parse("{\"new\\u006eame\":\"\\ud83d\\ude80\",\"min\":-9223372036854775808,\"max\":9223372036854775807}");
        Check(Equals(good["newname"], "\U0001f680") && Equals(good["min"], long.MinValue)
            && Equals(good["max"], long.MaxValue), "decode escape names, surrogate pairs and both integer boundaries");
    }

    private static void TestEndpointAndBodies()
    {
        Check(FronteraTunnelWire.TryEndpoint("https://127.0.0.1:8443", "https://", out var host, out var port)
            && host == "127.0.0.1" && port == 8443, "synthetic loopback");
        foreach (var invalid in new[]
        {
            "https://127.0.0.1", "https://127.0.0.1:443", "https://127.0.0.2:8443", "https://127.0.0.1:1023",
            "https://viewer.frontera.test:443", "https://Viewer.frontera.test", "https://viewer.frontera.test:08443",
            "https://viewer.frontera.test:٨٤٤٣", "https://viewer.frontera.test:65536", "https://viewer.frontera.test.",
            "https://viewer..test", "https://.viewer.test", "https://viewer.localhost", "https://viewer.invalid",
            "https://xn--viewer.test", "https://viewer.frontera.test/", "https://viewer.frontera.test?",
            "https://viewer.frontera.test\\", "https://viewer.frontera.test%2f", "https://viewer.frontera.test@evil.test",
        })
            Check(!FronteraTunnelWire.TryEndpoint(invalid, "https://", out _, out _), "reject noncanonical endpoint");
        foreach (var escaped in new[]
        {
            "{\"url\":\"https://viewer.frontera.test:8443\\u0000\"}",
            "{\"url\":\"https://127.0.0.1:8443\\u0000\"}",
            "{\"url\":\"https://viewer.frontera.test\\u0000\"}",
            "{\"url\":\"https://127.0.0.1\\u0000:8443\"}",
        })
            Check(!FronteraTunnelWire.TryEndpoint((string)Parse(escaped)["url"], "https://", out _, out _),
                "escaped NUL is rejected as part of a DNS or loopback endpoint");

        Check(FronteraTunnelWire.ValidResponseHeaders("application/json; charset=utf-8", "", -1), "PHP response headers");
        Check(!FronteraTunnelWire.ValidResponseHeaders("text/plain", "", -1)
            && !FronteraTunnelWire.ValidResponseHeaders("application/json", "gzip", 2)
            && !FronteraTunnelWire.ValidResponseHeaders("application/json; charset=utf-16", "", 2)
            && !FronteraTunnelWire.ValidResponseHeaders("application/json", "", 4097), "unexpected response metadata");
        var boundary = Encoding.UTF8.GetBytes("{}" + new string(' ', FronteraTunnelWire.MaxBytes - 2));
        Check(FronteraTunnelWire.TryReadBody(new MemoryStream(boundary), -1, () => true, out var bytes)
            && FronteraTunnelWire.TryDecode(bytes, out _), "exact bounded chunked response length permitted");
        Check(!FronteraTunnelWire.TryReadBody(new MemoryStream(new byte[4097]), -1, () => true, out _),
            "overlong unknown-length response rejected");
        Check(!FronteraTunnelWire.TryReadBody(new MemoryStream(new byte[4097]), 4097, () => true, out _),
            "overlong declared response rejected");
        Check(!FronteraTunnelWire.TryReadBody(new MemoryStream(boundary), 10, () => true, out _),
            "inconsistent declared length rejected");
        var calls = 0;
        Check(!FronteraTunnelWire.TryReadBody(new MemoryStream(boundary), -1, () => ++calls < 3, out _),
            "cancellation after final read blocks result");

        var offer = Offer();
        var wire = new FronteraTunnelWire(offer, () => offer, () => 10);
        Check(!wire.TryPost(FronteraTunnelOperation.Poll, new CancellationToken(true), out _),
            "pre-canceled call finishes before creating an HTTP request");
        var wrongRoute = (HttpWebRequest)WebRequest.Create(Text("viewer") + "/api/another.php");
        wrongRoute.Method = "POST";
        wrongRoute.AllowAutoRedirect = false;
        Check(!offer.TryAuthorize(wrongRoute) && wrongRoute.Headers[HttpRequestHeader.Authorization] == null,
            "credential refuses a different route");
        var correctRoute = (HttpWebRequest)WebRequest.Create(Text("viewer") + FronteraTunnelWire.DevicePath);
        correctRoute.Method = "POST";
        Check(!offer.TryAuthorize(correctRoute), "credential refuses a redirect-enabled request");
        correctRoute.AllowAutoRedirect = false;
        Check(offer.TryAuthorize(correctRoute) && correctRoute.Headers[HttpRequestHeader.Authorization] == "Bearer " + Text("bearer"),
            "credential attached only to the pinned device request");
        Check(FronteraTunnelWire.DevicePath == "/api/frontera-v2.php", "dedicated unchanged PHP path");
        var registered = Encoding.UTF8.GetBytes(Json.Serialize(Reply("registered")));
        var renewed = Encoding.UTF8.GetBytes(Json.Serialize(Reply("renewed")));
        var unavailable = Encoding.UTF8.GetBytes(Json.Serialize(Reply("unavailable")));
        var extraRenewed = Encoding.UTF8.GetBytes(Json.Serialize(Reply("renewed", "extra", true)));
        Check(FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.Poll, registered, out _)
            && FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.RenewMedia, renewed, out _)
            && !FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.RenewMedia, registered, out _)
            && !FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.RenewMedia, unavailable, out _)
            && !FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.RenewMedia, extraRenewed, out _),
            "unavailable, wrong operation, and extra members cannot become a renewal success");
        var signature = new string('a', 128);
        CheckEncode(FronteraTunnelOperation.Poll, "poll", 5, lease: new string('b', 64));
        CheckEncode(FronteraTunnelOperation.RegistrationOpen, "registration_open", 5, nonce: new string('a', 64));
        CheckEncode(FronteraTunnelOperation.RegistrationStatus, "registration_status", 7, lease: new string('b', 64),
            nonce: new string('a', 64), retiredGeneration: Int("generation") - 1);
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.Poll, Int("generation"), Text("public_key"), out _),
            "a poll without a lease cannot be encoded");
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.RegistrationStatus, Int("generation"), Text("public_key"), out _,
            lease: new string('b', 64), nonce: new string('a', 64)), "status requires a separate retired generation");
        CheckEncode(FronteraTunnelOperation.Prove, "prove", 6, Text("attempt"), signature: signature);
        CheckEncode(FronteraTunnelOperation.RegisterHost, "register_host", 9, Text("attempt"), Text("session"), signature, Text("kx"), Text("sign"));
        CheckEncode(FronteraTunnelOperation.ChallengeMedia, "challenge_media", 6, Text("attempt"), Text("session"));
        CheckEncode(FronteraTunnelOperation.RenewMedia, "renew_media", 7, Text("attempt"), Text("session"), signature);
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.Poll, Int("generation"), Text("public_key"), out _,
            attempt: Text("attempt"), lease: new string('b', 64)), "poll rejects extra attempt input");
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.Prove, Int("generation"), Text("public_key"), out _,
            new string('0', 32), signature: signature), "zero attempt rejected");
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.RenewMedia, Int("generation"), Text("public_key"), out _,
            Text("attempt"), Text("session") + "=", signature), "padded base64 rejected");
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.RegisterHost, Int("generation"), Text("public_key"), out _,
            Text("attempt"), Text("session"), signature, Text("kx"), Text("kx")), "duplicate channel public keys rejected");
        Check(!FronteraTunnelWire.TryEncode(FronteraTunnelOperation.Poll, Int("generation"), "04" + new string('1', 128), out _,
            lease: new string('b', 64)),
            "off-curve P-256 public key rejected");
    }

    private static void TestVectors()
    {
        var fp = FronteraTunnelProof.Hash(Hex(Text("public_key")));
        Check(FronteraTunnelProof.TryReadChallenge(Text("launch"), 1, Int("staff"), Offer(), fp, new byte[16], out var launch),
            "Go/PHP launch transcript");
        Check(FronteraTunnelProof.TryReadChallenge(Text("renew"), 2, Int("staff"), Offer(), fp, Hex(Text("raw_session")), out _),
            "Go/PHP renewal transcript");
        Check(!FronteraTunnelProof.TryReadChallenge(Text("launch"), 2, Int("staff"), Offer(), fp, new byte[16], out _)
            && !FronteraTunnelProof.TryReadChallenge(Text("launch"), 1, Int("staff") + 1, Offer(), fp, new byte[16], out _)
            && !FronteraTunnelProof.TryReadChallenge(Text("launch"), 1, Int("staff"), Offer(1, "different-bearer"), fp, new byte[16], out _)
            && !FronteraTunnelProof.TryReadChallenge(Text("renew"), 2, Int("staff"), Offer(), fp, new byte[16], out _),
            "operation, staff, bearer and session binding");
        foreach (var offset in new[] { 0, 33, 41, 49, 57, 65, 73, 74, 106 })
        {
            var corrupted = (byte[])launch.Clone();
            corrupted[offset] ^= 1;
            Check(!FronteraTunnelProof.TryReadChallenge(FronteraTunnelProof.Hex(corrupted), 1, Int("staff"), Offer(), fp, new byte[16], out _),
                "reject corrupted challenge field " + offset);
        }
        var zeroNonce = Text("launch").Substring(0, 244) + new string('0', 64);
        Check(!FronteraTunnelProof.TryReadChallenge(zeroNonce, 1, Int("staff"), Offer(), fp, new byte[16], out _), "nonzero nonce");
        var binding = Scope(launch);
        Check(FronteraTunnelWire.Base64Url(binding) == Text("binding"), "independent Go scope binding");
        var registration = BuildRegistration(binding);
        Check(FronteraTunnelProof.Hex(registration) == Text("registration_transcript"), "independent Go registration transcript");
    }

    private const long PolicyGeneration = 646956712259411904;

    private static void UsePolicyGeneration(byte[] challenge)
    {
        for (var i = 0; i < 8; ++i) challenge[73 - i] = (byte)(PolicyGeneration >> (i * 8));
    }

    private static Dictionary<string, object> PolicyReceipt(Dictionary<string, object> message)
    {
        const string policy = "8fa73b3bb46dfbf675b95be337f1445d793cf02117942ad3c9bef6c1bdbae3fe";
        var input = "frontera-staff-launch-v1\n" + policy + "\n" + message["attempt"] + "\n" + message["challenge"];
        return Object("scope", "screen_and_control", "enrollment_generation", Int("generation"),
            "reference_hash",
            "ad5336e02a39bdebd009bf4a73c54ff49bc54f6920b72a6bd037410efdf82686",
            "valid_from", 1797264000L, "expires_at", 1797264120L,
            "binding", FronteraTunnelProof.Hex(FronteraTunnelProof.Hash(Encoding.ASCII.GetBytes(input))));
    }

    private static void TestSupportReceipt()
    {
        long wall = Int("now"), elapsed = 10;
        Check(FronteraTunnelOffer.TryRead(Heartbeat(PolicyGeneration, 90), Text("viewer"), Text("bearer"),
            Int("agent"), 0, out var offer), "policy-bound offer");
        var wire = new FronteraTunnelWire(offer, () => offer, () => elapsed);
        using (var proof = new FronteraTunnelProof(wire, () => wall))
        {
            var bytes = ReplaceFingerprint(Text("launch"), proof.PublicKey);
            UsePolicyGeneration(bytes);
            var message = LaunchReply(bytes);
            var receipt = PolicyReceipt(message);
            Check(!proof.TryReadLaunch(message, out _), "rotated generation requires a receipt");
            message["support"] = receipt;
            Check(FronteraTunnelWire.TryReadResponse(FronteraTunnelOperation.Poll, Encoding.UTF8.GetBytes(Json.Serialize(message)),
                out var parsed) && proof.TryReadLaunch(parsed, out _), "verify portal policy and attempt at inclusive start");
            foreach (var key in receipt.Keys)
            {
                var changed = RoundTrip(message);
                var fields = (Dictionary<string, object>)changed["support"];
                fields[key] = fields[key] is long n ? (object)(n + 1) : new string('a', 64);
                Check(!proof.TryReadLaunch(changed, out _), "reject changed support " + key);
            }
            foreach (var key in new[] { "attempt", "role", "user_id" })
            {
                var changed = RoundTrip(message);
                changed[key] = key == "user_id" ? (object)24L : key == "role" ? "admin" : new string('a', 32);
                Check(!proof.TryReadLaunch(changed, out _), "reject launch drift " + key);
            }
            var extra = RoundTrip(message);
            ((Dictionary<string, object>)extra["support"])["allow"] = true;
            Check(!proof.TryReadLaunch(extra, out _), "reject unrecognized approval attributes");
            --wall;
            Check(!proof.TryReadLaunch(parsed, out _), "policy is not yet valid");
            ++wall;
            Check(proof.TryReadLaunch(parsed, out var launch), "verified scoped support");
            wall += 120000;
            Check(!proof.TryReadLaunch(parsed, out _) && !proof.TrySignLaunch(launch, out _), "expiry before signing");
        }
    }

    private static Dictionary<string, string> TestCng()
    {
        long elapsed = 10;
        long wall = Int("now");
        var offer = Offer();
        var active = offer;
        var wire = new FronteraTunnelWire(offer, () => active, () => elapsed);
        using (var proof = new FronteraTunnelProof(wire, () => wall))
        {
            var launchBytes = ReplaceFingerprint(Text("launch"), proof.PublicKey);
            var challenge = FronteraTunnelProof.Hex(launchBytes);
            var launchReply = Reply("launch", "attempt", Text("attempt"), "user_id", Int("staff"), "role", "tech", "challenge", challenge);
            var invalidRole = Copy(launchReply);
            invalidRole["role"] = "owner";
            Check(!proof.TryReadLaunch(invalidRole, out _), "unknown staff role rejected independently of device proof");
            var wrongActor = Copy(launchReply);
            wrongActor["user_id"] = Int("staff") + 1;
            Check(!proof.TryReadLaunch(wrongActor, out _), "staff field and challenge must agree");
            var alternateLaunch = Copy(launchReply);
            alternateLaunch["role"] = "admin";
            Check(proof.TryReadLaunch(alternateLaunch, out var changedRole), "permitted alternate role parsed before proof consumption");
            Check(proof.TryReadLaunch(RoundTrip(launchReply), out var launch), "parse actual CNG launch");
            var signatures = new string[12];
            Parallel.For(0, signatures.Length, i => proof.TrySignLaunch(launch, out signatures[i]));
            var launchProof = Array.Find(signatures, value => value != null);
            Check(Array.FindAll(signatures, value => value != null).Length == 1 && launchProof.Length == 128,
                "one concurrent CNG signature per launch in P1363 encoding");
            Check(!proof.TrySignLaunch(launch, out _), "launch transcript consumed");
            var injected = new FronteraTunnelProof.Launch(new object(), Text("attempt"), "tech", launchBytes);
            Check(!proof.TrySignLaunch(injected, out _), "unsigned launch context cannot be fabricated");
            var firstKey = proof.PublicKey;
            active = Offer(20);
            elapsed = 25;
            Check(wire.IsCurrent() && proof.PublicKey == firstKey, "new matching heartbeat retains the CNG key");

            var binding = FronteraTunnelWire.Base64Url(Scope(launchBytes));
            var registrationFields = Object("binding", binding, "nonce", Text("registration_nonce"), "registerByMs", Int("register_by"),
                "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("hard_expiry"), "viewerOrigin", Text("viewer"),
                "hostOrigin", Text("host"), "hostSocketTarget", Text("socket"));
            var registrationReply = Reply("register_required", "attempt", Text("attempt"), "session", Text("session"),
                "registration", registrationFields);
            var wrongAttempt = Copy(registrationReply);
            wrongAttempt["attempt"] = new string('1', 32);
            Check(!proof.TryReadRegistration(wrongAttempt, launch, out _), "registration attempt bound to original launch");
            Check(!proof.TryReadRegistration(registrationReply, changedRole, out _), "same transcript cannot substitute a different role");
            foreach (var replacement in new Dictionary<string, object>
            {
                ["binding"] = Text("binding"), ["authorityPublicKey"] = Text("kx"), ["nonce"] = new string('A', 43),
                ["viewerOrigin"] = "https://wrong.frontera.test", ["hostOrigin"] = "https://wrong.invalid",
                ["hostSocketTarget"] = "wss://viewer.frontera.test", ["hardExpiryMs"] = Int("now"),
                ["registerByMs"] = Int("register_by") + 1,
            })
            {
                var wrong = Copy(registrationFields);
                wrong[replacement.Key] = replacement.Value;
                var reply = Copy(registrationReply);
                reply["registration"] = wrong;
                Check(!proof.TryReadRegistration(reply, launch, out _), "registration rejects changed " + replacement.Key);
            }
            Check(proof.TryReadRegistration(RoundTrip(registrationReply), launch, out var registration), "frozen registration scope");
            Check(!proof.TryReadRegistration(registrationReply, launch, out _), "duplicate registration cannot reset deadlines");
            var registrationClock = new FronteraTunnelProof.Registration(new object(), launch, Text("session"), binding,
                Text("registration_nonce"), Text("authority"), Text("socket"), wall, elapsed, Int("register_by"), Int("hard_expiry"));
            Check(!registrationClock.IsBefore(Int("register_by"), wall, elapsed + Int("register_by") - wall)
                && !registrationClock.IsBefore(Int("register_by"), wall, elapsed),
                "registration expires monotonically and cannot re-open on rollback");
            Check(!proof.TrySignRegistration(registration, Text("authority"), Text("sign"), out _), "host key cannot equal the authority");
            Check(proof.TrySignRegistration(registration, Text("kx"), Text("sign"), out var registrationProof), "real CNG registration signature");
            Check(!proof.TrySignRegistration(registration, Text("kx"), Text("sign"), out _), "no second signature for registration attempt");

            var boot = Object("role", "host", "sid", Text("session"), "binding", binding, "purpose", "staff", "viewerOrigin", Text("viewer"),
                "hostOrigin", Text("host"), "sourceOrigin", Text("host"), "socketTarget", Text("socket"), "authorityPublicKey", Text("authority"),
                "hardExpiryMs", Int("hard_expiry"), "tickets", Object("control", Text("control"), "media", Text("media")));
            foreach (var replacement in new Dictionary<string, object>
            {
                ["role"] = "viewer", ["binding"] = Text("binding"), ["sid"] = "AAAAAAAAAAAAAAAAAAAAAA",
                ["sourceOrigin"] = Text("viewer"), ["purpose"] = "customer", ["socketTarget"] = "wss://wrong.test",
                ["hardExpiryMs"] = Int("hard_expiry") + 1, ["tickets"] = Object("control", Text("control"), "media", Text("control")),
            })
            {
                var wrong = Copy(boot);
                wrong[replacement.Key] = replacement.Value;
                Check(!proof.TryReadHostBootstrap(Reply("connected", "bootstrap", wrong), registration, out _),
                    "bootstrap rejects changed " + replacement.Key);
            }
            Check(proof.TryReadHostBootstrap(RoundTrip(Reply("connected", "bootstrap", boot)), registration, out var bootstrap)
                && bootstrap.ControlTicket != bootstrap.MediaTicket, "host-only bootstrap");
            Check(!proof.TryReadHostBootstrap(Reply("connected", "bootstrap", boot), registration, out _),
                "duplicate bootstrap cannot repeat delivery");
            var renewal = FronteraTunnelProof.Hex(ReplaceFingerprint(Text("renew"), proof.PublicKey));
            var renewalReply = Reply("renewal", "challenge", renewal);
            Check(!proof.TrySignRenewal(Reply("renewal", "challenge", challenge), bootstrap, out _),
                "launch challenge cannot renew");
            var wrongSession = Hex(renewal);
            wrongSession[106] ^= 1;
            Check(!proof.TrySignRenewal(Reply("renewal", "challenge", FronteraTunnelProof.Hex(wrongSession)), bootstrap, out _),
                "wrong session cannot renew");
            Check(proof.TrySignRenewal(RoundTrip(renewalReply), bootstrap, out var renewalProof), "real CNG renewal signature");
            Check(!proof.TrySignRenewal(renewalReply, bootstrap, out _), "renewal transcript consumed");

            wall = Int("hard_expiry");
            var fresh = Hex(renewal);
            fresh[153] ^= 1;
            var anotherRenewal = Reply("renewal", "challenge", FronteraTunnelProof.Hex(fresh));
            Check(!proof.TrySignRenewal(anotherRenewal, bootstrap, out _), "hard expiry blocks future renewal");
            wall = Int("now");
            Check(!proof.TrySignRenewal(anotherRenewal, bootstrap, out _), "wall rollback cannot revive an observed expiry");
            Check(proof.FinishRun(launch) && !proof.FinishRun(launch)
                && !proof.TrySignRenewal(anotherRenewal, bootstrap, out _), "completed run cannot submit again");
            active = Offer(30, "replacement-bearer");
            elapsed = 31;
            Check(!wire.IsCurrent() && !proof.TryReadLaunch(launchReply, out _), "bearer rotation invalidates proof lane");

            return new Dictionary<string, string>
            {
                ["public_key"] = proof.PublicKey, ["launch"] = launchProof, ["registration"] = registrationProof, ["renewal"] = renewalProof,
            };
        }
    }

    private static void TestCapacity()
    {
        Check(FronteraTunnelProof.FullRunProofs == 92 && FronteraTunnelProof.MaxRunRenewals == 90,
            "30-minute maximum reserves launch and registration plus 20-second renewals");
        Check(FronteraTunnelProof.HasFullRunCapacity(4004, 4096) && !FronteraTunnelProof.HasFullRunCapacity(4005, 4096)
            && !FronteraTunnelProof.HasFullRunCapacity(4096, 4096) && !FronteraTunnelProof.HasFullRunCapacity(-1, 4096),
            "exact replay capacity and one below at production limit");
        Check(FronteraTunnelProof.HasFullRunCapacity(3974, 4096, console: true) && !FronteraTunnelProof.HasFullRunCapacity(3975, 4096, console: true),
            "a session that follows the Windows screen renews every fifteen seconds and keeps more in reserve");

        var now = Int("now");
        long elapsed = 10;
        var latest = Offer();
        const int testLimit = FronteraTunnelProof.FullRunProofs + 1;
        using (var blockedAtPreflight = new ManualResetEventSlim())
        using (var releasePreflight = new ManualResetEventSlim())
        {
            TestRetiredWireRecovery(blockedAtPreflight, releasePreflight, now, elapsed, latest, testLimit);
        }

        var liveWire = new FronteraTunnelWire(latest, () => latest, () => elapsed);
        using (var proof = new FronteraTunnelProof(liveWire, () => now, testLimit))
        {
            var launchBytes = ReplaceFingerprint(Text("launch"), proof.PublicKey);
            Check(proof.TryReadLaunch(LaunchReply(launchBytes), out var launch) && proof.TrySignLaunch(launch, out _),
                "start run for renewal limit");
            var binding = FronteraTunnelWire.Base64Url(Scope(launchBytes));
            var registration = Reply("register_required", "attempt", Text("attempt"), "session", Text("session"),
                "registration", Object("binding", binding, "nonce", Text("registration_nonce"),
                    "registerByMs", Int("register_by"), "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("hard_expiry"),
                    "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "hostSocketTarget", Text("socket")));
            Check(proof.TryReadRegistration(registration, launch, out var registered)
                && proof.TrySignRegistration(registered, Text("kx"), Text("sign"), out _), "registration fits in active run reserve");
            var boot = Reply("connected", "bootstrap", Object("role", "host", "sid", Text("session"), "binding", binding, "purpose", "staff",
                "viewerOrigin", Text("viewer"), "hostOrigin", Text("host"), "sourceOrigin", Text("host"), "socketTarget", Text("socket"),
                "authorityPublicKey", Text("authority"), "hardExpiryMs", Int("hard_expiry"),
                "tickets", Object("control", Text("control"), "media", Text("media"))));
            Check(proof.TryReadHostBootstrap(boot, registered, out var active), "bootstrapped run retains full renewal reserve");

            var renew = ReplaceFingerprint(Text("renew"), proof.PublicKey);
            Dictionary<string, object> last = null;
            for (var i = 0; i < FronteraTunnelProof.MaxRunRenewals; i++)
            {
                renew[153] = (byte)i;
                last = Reply("renewal", "challenge", FronteraTunnelProof.Hex(renew));
                Check(proof.TrySignRenewal(last, active, out _), "reserved renewal " + (i + 1));
            }
            Check(!proof.TrySignRenewal(last, active, out _) && liveWire.IsCurrent(),
                "last renewal replay is refused without spending or retiring the active proof");
            renew[153] = (byte)FronteraTunnelProof.MaxRunRenewals;
            Check(!proof.TrySignRenewal(Reply("renewal", "challenge", FronteraTunnelProof.Hex(renew)), active, out _)
                && liveWire.Retirement == FronteraTunnelRetirement.ProofCapacityExhausted
                && !liveWire.TryPost(FronteraTunnelOperation.Poll, CancellationToken.None, out _), "fresh renewal beyond run limit retires wire");
        }
    }

    private static void TestRetiredWireRecovery(ManualResetEventSlim blockedAtPreflight, ManualResetEventSlim releasePreflight,
        long now, long elapsed, FronteraTunnelOffer latest, int testLimit)
    {
        var ownerThread = Environment.CurrentManagedThreadId;
        FronteraTunnelOffer Latest()
        {
            if (Environment.CurrentManagedThreadId != ownerThread)
            {
                blockedAtPreflight.Set();
                if (!releasePreflight.Wait(5000)) throw new InvalidOperationException("Fixture poll release timed out");
            }
            return latest;
        }
        var oldWire = new FronteraTunnelWire(latest, Latest, () => elapsed);
        string oldKey;
        Task<bool> poll = null;
        using (var proof = new FronteraTunnelProof(oldWire, () => now, testLimit))
        {
            oldKey = proof.PublicKey;
            var openNonce = new string('a', 64);
            var open = oldWire.Prepare(FronteraTunnelOperation.RegistrationOpen, nonce: openNonce);
            var leaseReply = Reply("opened", "lease", new string('b', 64), "nonce", openNonce,
                "generation", latest.Generation, "binding", FronteraTunnelProof.Hex(FronteraTunnelProof.Hash(Hex(oldKey))));
            Check(oldWire.TryAcceptRegistrationOpen(open, Encoding.UTF8.GetBytes(Json.Serialize(leaseReply))),
                "capacity fixture binds its synthetic lease");
            var launchBytes = ReplaceFingerprint(Text("launch"), oldKey);
            var firstReply = LaunchReply(launchBytes);
            Check(proof.TryReadLaunch(firstReply, out var launch) && proof.TrySignLaunch(launch, out _)
                && proof.FinishRun(launch) && oldWire.IsCurrent(), "exact remaining full-run reserve keeps the key available");
            Check(proof.TryReadLaunch(firstReply, out launch) && !proof.TrySignLaunch(launch, out _),
                "finished launch replay remains consumed near capacity");
            launchBytes[153] ^= 1;
            Check(proof.TryReadLaunch(LaunchReply(launchBytes), out launch) && proof.TrySignLaunch(launch, out _)
                && oldWire.IsCurrent(), "active run retains its proof reserve");
            poll = Task.Run(() => oldWire.TryPost(FronteraTunnelOperation.Poll, CancellationToken.None, out _));
            try
            {
                Check(blockedAtPreflight.Wait(5000), "fixture poll stopped in preflight before any network");
                Check(proof.FinishRun(launch) && oldWire.Retirement == FronteraTunnelRetirement.ProofCapacityExhausted
                    && !oldWire.TryPost(FronteraTunnelOperation.Poll, CancellationToken.None, out _),
                    "finishing below reserve retires before the next wire poll");
                Check(!oldWire.TryCreateReplacement(true, out _), "replacement requires disposed signing key");
                proof.Dispose();
                Check(!oldWire.TryCreateReplacement(true, out _), "replacement waits for all old calls to return");
            }
            finally
            {
                // Even on assertion failure, the preflight poll must be retired before it is released.
                proof.Dispose();
                releasePreflight.Set();
                if (!poll.Wait(5000)) throw new InvalidOperationException("Fixture poll failed to drain");
            }
        }

        Check(!poll.Result, "preflight poll exits upon retirement without requesting the endpoint");
        Check(oldWire.Retirement == FronteraTunnelRetirement.ProofCapacityExhausted
            && !oldWire.TryCreateReplacement(false, out _), "expiry evidence required and disposal preserves reason");
        elapsed += FronteraTunnelOffer.LifetimeMilliseconds;
        Check(!oldWire.TryCreateReplacement(true, out _), "expired heartbeat cannot recover a retired lane");
        latest = Offer(elapsed);
        Check(!oldWire.IsCurrent() && !oldWire.TryPost(FronteraTunnelOperation.Poll, CancellationToken.None, out _),
            "matching heartbeat never revives retired wire");
        Check(oldWire.TryCreateReplacement(true, out var freshWire) && !oldWire.TryCreateReplacement(true, out _),
            "current matching offer and broker expiry permit only one distinct replacement");
        using (var proof = new FronteraTunnelProof(freshWire, () => now))
        {
            Check(proof.PublicKey != oldKey && freshWire.IsCurrent(), "replacement binds a new ephemeral key");
            Check(!proof.TryReadLaunch(LaunchReply(ReplaceFingerprint(Text("launch"), oldKey)), out _),
                "replacement rejects old wire transcript");
        }
    }

    private static Dictionary<string, object> LaunchReply(byte[] challenge)
        => Reply("launch", "attempt", Text("attempt"), "user_id", Int("staff"), "role", "tech",
            "challenge", FronteraTunnelProof.Hex(challenge));

    private static byte[] ReplaceFingerprint(string challengeHex, string publicKey)
    {
        var bytes = Hex(challengeHex);
        Buffer.BlockCopy(FronteraTunnelProof.Hash(Hex(publicKey)), 0, bytes, 74, 32);
        return bytes;
    }

    private static byte[] Scope(byte[] launch) => FronteraTunnelProof.BuildScopeBinding(launch, 2, Hex(Text("attempt")),
        Hex(Text("raw_session")), Base64(Text("authority")), Int("hard_expiry"), Text("viewer"), Text("host"), Text("socket"));

    private static byte[] BuildRegistration(byte[] binding)
        => FronteraTunnelProof.BuildRegistrationTranscript(binding, Base64(Text("registration_nonce")), Int("register_by"),
            Base64(Text("kx")), Base64(Text("sign")));

    private static void CheckEncode(FronteraTunnelOperation operation, string op, int keys,
        string attempt = null, string session = null, string signature = null, string kx = null, string sign = null,
        string lease = null, string nonce = null, long? retiredGeneration = null)
    {
        Check(FronteraTunnelWire.TryEncode(operation, Int("generation"), Text("public_key"), out var bytes,
            attempt, session, signature, kx, sign, lease, nonce, retiredGeneration), "encode request " + op);
        var decoded = Decode(bytes);
        Check(decoded.Count == keys && Equals(decoded["protocol"], FronteraTunnelWire.Protocol) && Equals(decoded["op"], op)
            && Equals(decoded["generation"], Int("generation")) && Equals(decoded["public_key"], Text("public_key"))
            && !decoded.ContainsKey("role") && !decoded.ContainsKey("user_id"), "exact device contract " + op);
        Requests.Add(op, Encoding.UTF8.GetString(bytes));
    }

    private static bool OfferIsAccepted(object generation, object ttl = null,
        string contract = FronteraTunnelWire.Protocol, string origin = null)
        => FronteraTunnelOffer.TryRead(Heartbeat(generation, ttl ?? 90, contract), origin ?? Text("viewer"), Text("bearer"),
            Int("agent"), 0, out _);

    private static FronteraTunnelOffer Offer(long receivedAt = 1, string bearer = null)
    {
        if (!FronteraTunnelOffer.TryRead(Heartbeat(Int("generation"), 90), Text("viewer") + "/", bearer ?? Text("bearer"),
            Int("agent"), receivedAt, out var offer)) throw new InvalidOperationException("Valid fixture offer rejected");
        return offer;
    }

    private static Dictionary<string, object> Heartbeat(object generation, object ttl, string contract = FronteraTunnelWire.Protocol)
        => Object("ok", true, "agent_id", Int("agent"), "frontera", Object("contract", contract, "generation", generation, "ttl_seconds", ttl));

    private static Dictionary<string, object> Object(params object[] pairs)
    {
        var result = new Dictionary<string, object>(StringComparer.Ordinal);
        for (var i = 0; i < pairs.Length; i += 2) result.Add((string)pairs[i], pairs[i + 1]);
        return result;
    }

    private static Dictionary<string, object> Reply(string state, params object[] pairs)
    {
        var result = Object(pairs);
        result.Add("protocol", FronteraTunnelWire.Protocol);
        result.Add("state", state);
        return result;
    }

    private static Dictionary<string, object> Copy(Dictionary<string, object> source) => new Dictionary<string, object>(source);
    private static Dictionary<string, object> RoundTrip(Dictionary<string, object> source) => Parse(Json.Serialize(source));
    private static Dictionary<string, object> Parse(string value) => Decode(Encoding.UTF8.GetBytes(value));
    private static Dictionary<string, object> Decode(byte[] bytes) => FronteraTunnelWire.TryDecode(bytes, out var obj)
        ? obj : throw new InvalidOperationException("Fixture JSON parse failed");
    private static string Text(string key) => (string)Fixture[key];
    private static long Int(string key) => (long)Fixture[key];
    private static byte[] Hex(string value) => FronteraTunnelProof.TryHex(value, value.Length / 2, out var bytes)
        ? bytes : throw new InvalidOperationException("Fixture hex parse failed");
    private static byte[] Base64(string value) => FronteraTunnelWire.TryBase64Url(value, 32, out var bytes)
        ? bytes : throw new InvalidOperationException("Fixture base64url parse failed");

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
        _checks++;
    }
}
