using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using EightWest.Desktop;

internal static partial class Program
{
    private static int assertions;
    private const long Now = 1800000000;
    private static string Id(char c) => new string(c, 32);
    private static void Check(bool value, string name) { assertions++; if (!value) throw new Exception(name); }
    private static DesktopGrant Grant() => new DesktopGrant { contract = DesktopContract.ControlVersion,
        session_id = Id('a'), task_id = Id('b'), conversation_id = Id('c'), epoch = Id('d'),
        origin_channel = "portal", subject = "t2u3", display_name = "Test user", device_name = "Synthetic PC",
        intent = "Read the requested window", expires_at = Now + 300, allowed_origins = new string[0] };
    private static CuaCommand Command() => new CuaCommand { contract = CuaCommand.Version, session_id = Id('a'),
        task_id = Id('b'), epoch = Id('d'), action_id = Id('e'), expires_at = Now + 60,
        permissions = new CuaPermissions { browser = true, desktop = true, launch = true },
        method = "tools/call", params_json = "{}" };
    private static int Main()
    {
        try { RunTests(); return 0; }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }

    private static void RunTests()
    {
        SessionEndCases();
        ChatProfileCases();
        ChatWindowSizeCases();
        PairingLifetimeCases();
        ResumeCases();
        ReconnectScheduleCases();
        ConnectionMessageCases();
        DisconnectDiagnosticCases();
        foreach (var reason in new[] { "native_stop" })
            Check(CompanionLaunch.PausesNewWork(reason) && CompanionLaunch.StopsAllWork(reason), "explicit control ends all work and pauses new requests: " + reason);
        foreach (var reason in new[] { "stopped", "result_unknown", "support_busy", "action_expired" })
            Check(!CompanionLaunch.PausesNewWork(reason) && !CompanionLaunch.StopsAllWork(reason), "task ending does not pause independent computer work: " + reason);
        foreach (var reason in new[] { "desktop_locked", "session_unavailable", "connection_lost", "companion_closed" })
            Check(!CompanionLaunch.PausesNewWork(reason) && CompanionLaunch.StopsAllWork(reason), "actual session loss cancels work without fabricating a user pause: " + reason);
        Check(!CompanionLaunch.ReportsNativeStop("stopped") && !CompanionLaunch.ReportsNativeStop("task_expired"), "server completion and expiry cannot be rewritten as a new native Stop");
        Check(CompanionLaunch.ReportsNativeStop("native_stop") && CompanionLaunch.ReportsNativeStop("desktop_locked"), "explicit Stop and actual desktop loss still report to the server");
        Check(CompanionLaunch.TaskEndReason(new InvalidOperationException("task_changed")) == "session_unavailable",
            "a reply for a task the server replaced ends only that task, as a lease mismatch does");
        Check(CompanionLaunch.TaskEndReason(new InvalidOperationException("desktop_locked")) == "desktop_locked",
            "leaving the default desktop ends the task as the poll lock check does");
        foreach (var reason in new[] { "revoked", "unauthorized", "session_expired", "pairing_expired", "native_pairing_changed", "connection_lease_invalid", "actor_unavailable", "invalid_response" })
            Check(CompanionLaunch.TaskEndReason(new InvalidOperationException(reason)) == null,
                "authority, integrity and expiry refusals still end the pairing: " + reason);
        Check(CompanionLaunch.TaskEndReason(new System.Net.Http.HttpRequestException("task_changed")) == null
            && CompanionLaunch.TaskEndReason(new InvalidOperationException("future_refusal")) == null,
            "only the two typed task-scoped refusals end a task; any other error keeps its existing handling");
        foreach (var reason in new[] { "session_unavailable", "desktop_locked" })
            Check(!CompanionLaunch.PausesNewWork(reason) && CompanionLaunch.ReportsNativeStop(reason),
                "a task-scoped end neither pauses new work nor hides the Stop from the server: " + reason);
        var activation = new SessionGate();
        activation.StartAuthorizedTask(Grant(), Now);
        activation.BeginHumanReview(); Check(!activation.CanObserve(Now), "explicit review still suspends observation");
        activation.EndHumanReview(); Check(activation.CanObserve(Now), "review completion preserves the task without a passive input monitor");
        var lifetime = new PairingLifetime(Id('a'), Now + 100, Now);
        ConnectionLease connectionLease(long expires = Now + 1800) => new ConnectionLease { version = 1, pairing_id = Id('a'), expires_at = expires, server_unix_ms = Now * 1000 };
        lifetime.Accept(connectionLease(), Now, 100);
        Check(lifetime.ExpiresAt == Now + 1800, "authenticated lease refresh changes only connection expiry");
        foreach (var invalid in new[] { new ConnectionLease { version = 1, pairing_id = Id('b'), expires_at = Now + 1700, server_unix_ms = Now * 1000 },
            new ConnectionLease { version = 2, pairing_id = Id('a'), expires_at = Now + 1700, server_unix_ms = Now * 1000 },
            connectionLease(Now + 1801), connectionLease(Now), new ConnectionLease { version = 1, pairing_id = Id('a'), expires_at = Now + 1700, server_unix_ms = Now * 1000 - 1 } })
        {
            var refused = false; try { lifetime.Accept(invalid, Now, 100); } catch (InvalidOperationException) { refused = true; }
            Check(refused && lifetime.ExpiresAt == Now + 1800, "wrong pairing malformed late or excessive lease is refused without mutation");
        }
        lifetime.Accept(connectionLease(Now + 50), Now, 100);
        Check(lifetime.ExpiresAt == Now + 50, "a shorter verified authority deadline is honored");
        var expiredLease = new PairingLifetime(Id('a'), Now + 1, Now);
        var deniedExpiry = false; try { expiredLease.Accept(connectionLease(), Now + 1, 0); } catch (InvalidOperationException) { deniedExpiry = true; }
        Check(deniedExpiry, "expired connection cannot be revived by a delayed reply");
        lifetime.Disconnect(); var deniedDisconnect = false;
        try { lifetime.Accept(connectionLease(), Now, 0); } catch (InvalidOperationException) { deniedDisconnect = true; }
        Check(deniedDisconnect && !lifetime.Active, "disconnect permanently invalidates this transport generation");
        Check(CompanionLaunch.TemporaryConnectionFailure(new System.Net.Http.HttpRequestException())
            && CompanionLaunch.TemporaryConnectionFailure(new TaskCanceledException())
            && CompanionLaunch.TemporaryConnectionFailure(new InvalidOperationException("desktop_clock_invalid")),
            "temporary transport and delayed clock failures can recover under the same pairing");
        foreach(var reason in new[]{"revoked","unauthorized","session_expired","pairing_expired","native_pairing_changed","connection_lease_invalid"})
            Check(!CompanionLaunch.TemporaryConnectionFailure(new InvalidOperationException(reason)), "actual authority or integrity failure still ends pairing: "+reason);
        // Only the loss of the pairing itself sends the person back through Reconnect and sign-in.
        foreach (var reason in new[] { "unauthorized", "revoked", "expired", "session_expired", "pairing_expired", "actor_unavailable", "device_reassigned",
            "device_unavailable", "customer_unavailable", "customer_access_changed", "tenant_mismatch", "unsupported_platform", "native_pairing_changed", "connection_lease_invalid", "invalid_response",
            "redirect_refused", "response_too_large" })
            Check(CompanionLaunch.EndsPairing(reason) && CompanionLaunch.Scope(new InvalidOperationException(reason)) == FailureScope.Pairing,
                "lost authority, lifetime or integrity ends the pairing: " + reason);
        foreach (var reason in new[] { "identity_unavailable", "capability_disabled", "tool_restriction", "execution_busy",
            "support_busy", "inactive", "desktop_upgrade_required", "connection_unavailable", "cleanup_unavailable", "a_refusal_added_later" })
            Check(!CompanionLaunch.EndsPairing(reason) && CompanionLaunch.Scope(new InvalidOperationException(reason)) == FailureScope.Task,
                "a refusal that leaves the pairing intact ends at most the task: " + reason);
        foreach (var error in new Exception[] { new System.Net.Http.HttpRequestException(), new TaskCanceledException(), new System.IO.IOException(),
            new InvalidOperationException("desktop_clock_invalid") })
            Check(CompanionLaunch.Scope(error) == FailureScope.Temporary, "an outage is neither a refusal nor a lost pairing: " + error.GetType().Name);
        foreach (var error in new Exception[] { new InvalidOperationException("Object reference not set"), new InvalidOperationException("PRIVATE bearer"),
            new InvalidOperationException(""), new InvalidOperationException(new string('a', 81)), new ArgumentException("identity_unavailable"),
            new NullReferenceException() })
            Check(CompanionLaunch.Scope(error) == FailureScope.Pairing, "an error that is not a server refusal keeps ending the pairing");
        Check(CompanionLaunch.RefusedChecksBeforeDisconnect * 5 == 120, "a refusal that lasts two minutes of connection checks ends the connection");
        var health = new ConnectionHealth();
        Check(!health.Missed() && !health.Missed() && health.Misses == 2, "one or two unanswered checks do not interrupt work");
        Check(health.Missed() && health.Missed() && health.Misses == ConnectionHealth.MissLimit, "the third unanswered check in a row interrupts work, and stays interrupted");
        health.Confirmed();
        Check(health.Misses == 0 && !health.Missed(), "a confirmed check starts the count again");
        foreach (var tool in new[] { "list_apps", "list_windows", "get_window_state", "get_browser_state" })
            Check(CuaCommand.ReadOnly("tools/call", tool), "a read changes nothing on the computer: " + tool);
        foreach (var method in new[] { "tools/list", "resources/list", "resources/read" })
            Check(CuaCommand.ReadOnly(method, null), "catalog and guide requests are reads: " + method);
        foreach (var tool in new[] { "click", "type_text", "set_value", "hotkey", "scroll", "launch_app", "browser_click", "browser_navigate",
            "browser_prepare", "start_session", "get_window_state2", "", null })
            Check(!CuaCommand.ReadOnly("tools/call", tool), "any other call may have acted: " + (tool ?? "(none)"));
        Check(CuaCommand.DeadlineSeconds(true, 60) == 15 && CuaCommand.DeadlineSeconds(true, 9) == 9 && CuaCommand.DeadlineSeconds(true, -3) == 1,
            "a read is cut short and never outlives its command");
        Check(CuaCommand.DeadlineSeconds(false, 60) == 55 && CuaCommand.DeadlineSeconds(false, 20) == 20 && CuaCommand.DeadlineSeconds(false, 0) == 1,
            "an action keeps the time left on its command");
        Check(!CompanionLaunch.IdleStatus(false,false,false,"checking").Contains("Connected"),"native pairing waits for authenticated bind before connected status");
        Check(CompanionLaunch.IdleStatus(true,false,false,"unavailable").Contains("temporarily unavailable"),"idle native polling cannot hide failed computer tools");
        Check(CompanionLaunch.IdleStatus(true,false,true,"ready").Contains("paused"),"Stop is not hidden by successful connection or tool polling");
        Check(CompanionLaunch.IdleStatus(true,false,false,"ready").Contains("ready"),"successful tool polling restores readiness");
        var connectionWire = new Dictionary<string, object> { ["ok"] = true, ["state"] = "stopped", ["connection"] = new Dictionary<string, object> {
            ["version"] = 1, ["pairing_id"] = Id('a'), ["expires_at"] = Now + 100, ["server_unix_ms"] = Now * 1000 } };
        Check(WireValidation.Connection(connectionWire) && !WireValidation.Reply(connectionWire), "connection metadata is opt-in and rejected by legacy reply parser");
        connectionWire["grant"] = null;
        Check(!WireValidation.Connection(connectionWire), "connection renewal cannot carry a task grant");
        Check(CompanionLaunch.TryParse(Array.Empty<string>(), out var show) && show, "manual EXE launch opens chat");
        Check(CompanionLaunch.TryParse(new[] { "--show" }, out show) && show, "Start menu opens chat");
        Check(CompanionLaunch.TryParse(new[] { "--background" }, out show) && !show, "logon stays in tray");
        Check(!CompanionLaunch.TryParse(new[] { "--show", "https://evil.example" }, out show), "launch cannot carry an external target");
        Check(!CompanionLaunch.TryParse(new[] { "--approve" }, out show), "launch cannot carry approval");
        Check(!CompanionLaunch.TryParse(new[] { "--background", "--show" }, out show), "ambiguous launch refused");
        Check(!CompanionLaunch.TryParse(null, out show), "invalid launch refused");
        Check(CompanionLaunch.ConnectionMessage("revoked").Contains("no longer authorized"), "revocation stays explicit");
        Check(CompanionLaunch.ConnectionMessage("pairing_expired").Contains("expired"), "expired pairing is reconnectable");
        Check(CompanionLaunch.ConnectionMessage("peer_signature").Contains("could not verify"), "failed local trust never suggests proceeding");
        Check(!CompanionLaunch.ConnectionMessage("private bearer-value").Contains("bearer-value"), "untrusted transport exception is not displayed");
        const string portalUrl = "https://safeharbor.8westit.com/portal/desktop.php?pair=" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string signedOut = "https://safeharbor.8westit.com/portal/signed-out.php";
        foreach (var reason in new[] { "revoked", "unauthorized", "expired", "session_expired", "pairing_expired" })
            Check(CompanionLaunch.KeepsSignedOutPage(reason, signedOut, portalUrl), "the signed-out page stays readable after its pairing ends: " + reason);
        Check(CompanionLaunch.KeepsSignedOutPage("unauthorized", "https://SafeHarbor.8westit.com/portal/signed-out.php?from=desktop", portalUrl),
            "the signed-out page is recognised by origin and path, whatever its query");
        foreach (var reason in new[] { "webview_unavailable", "pairing_unavailable", "broker_unavailable", "peer_signature", "connection_lost", "", null })
            Check(!CompanionLaunch.KeepsSignedOutPage(reason, signedOut, portalUrl), "a failure that is not the pairing ending still hides the chat: " + reason);
        foreach (var page in new[] { "https://safeharbor.8westit.com/portal/desktop.php", "https://safeharbor.8westit.com/portal/signed-out.php/",
            "https://safeharbor.8westit.com/Portal/Signed-Out.php", "https://safeharbor.8westit.com/signed-out.php",
            "https://evil.example.com/portal/signed-out.php", "https://safeharbor.8westit.com.evil.example/portal/signed-out.php",
            "http://safeharbor.8westit.com/portal/signed-out.php", "https://safeharbor.8westit.com:8443/portal/signed-out.php",
            "about:blank", "", null })
            Check(!CompanionLaunch.KeepsSignedOutPage("revoked", page, portalUrl), "only the portal's own signed-out page stays visible: " + page);
        Check(!CompanionLaunch.KeepsSignedOutPage("revoked", signedOut, null) && !CompanionLaunch.KeepsSignedOutPage("revoked", signedOut, ""),
            "no portal origin, no signed-out page");
        Check(CompanionLaunch.SignedOutMessage.Contains("signed out") && CompanionLaunch.SignedOutMessage.Contains("Reconnect"),
            "the window says the person signed out and how to come back");
        Check(CompanionLaunch.ConnectionMessage("pairing_identity_unavailable").Contains("Windows sign-in"), "local identity failure is distinct from network advice");
        Check(CompanionLaunch.ConnectionMessage("pairing_agent_unavailable").Contains("service is unavailable"), "agent readiness failure is explicit");
        Check(CompanionLaunch.ConnectionMessage("pairing_unavailable").Contains("did not complete"), "silent broker close identifies incomplete local exchange");
        Check(CompanionLaunch.ConnectionMessage("pairing_backend_unavailable").Contains("server"), "backend failure identifies service-to-server connection");
        Check(CompanionLaunch.ConnectionMessage("pairing_timeout").Contains("will not repeat"), "timed out pairing does not imply replay");
        Check(DesktopContract.IsId(Id('a')), "canonical id");
        foreach (var bad in new[] { Id('a') + "\n", "\n" + Id('a'), Id('a').ToUpperInvariant(), Id('a') + "0", "", null })
            Check(!DesktopContract.IsId(bad), "strict id rejection");
        foreach (var origin in new[] { "https://example.com", "https://a.example.com" })
            Check(DesktopContract.IsHttpsOrigin(origin), "canonical origin");
        foreach (var origin in new[] { "https://example.com/", "https://example.com/a", "https://user@example.com",
            "http://example.com", "https://localhost", "https://127.0.0.1", "https://example.com:8443", "javascript:alert(1)" })
            Check(!DesktopContract.IsHttpsOrigin(origin), "origin rejection");
        var grant = Grant(); grant.subject += "\n"; Check(!grant.Valid(Now), "strict subject");
        long monotonic = 1000; var serverClock = new DesktopServerClock(() => monotonic, 1000);
        var serverMilliseconds = 1791302400000L;
        serverClock.Bind(Id('a')); serverClock.Sample(Id('a'), serverMilliseconds, 800, 1000);
        Check(serverClock.Now == serverMilliseconds / 1000, "authenticated clock replaces skewed local wall time");
        monotonic += 1500;
        Check(serverClock.Now == serverMilliseconds / 1000 + 1, "desktop clock advances from monotonic elapsed time");
        serverClock.Sample(Id('a'), serverMilliseconds - 5000, 2400, 2500);
        Check(serverClock.Now == serverMilliseconds / 1000 + 1, "older server sample cannot extend a grant by moving time backward");
        try { serverClock.Sample(Id('a'), serverMilliseconds, 0, 4000); Check(false, "slow clock sample accepted"); }
        catch (InvalidOperationException) { Check(true, "unbounded clock round trip is refused"); }
        monotonic = 4300;
        serverClock.Sample(Id('a'), serverMilliseconds + 3200, 4100, 4300);
        Check(serverClock.Now == (serverMilliseconds + 3300) / 1000, "fresh authenticated poll recovers after a delayed sample is refused");
        try { serverClock.Sample(Id('b'), serverMilliseconds, 2400, 2500); Check(false, "other pairing sample accepted"); }
        catch (InvalidOperationException) { Check(true, "clock sample is bound to current authenticated pairing"); }
        monotonic += 901000;
        Check(serverClock.Now > serverMilliseconds / 1000 + 900, "elapsed time during suspended work cannot extend the task lifetime");
        foreach (var offset in new[] { -86400000L, 86400000L })
        {
            var isolated = new DesktopServerClock(() => 1000, 1000); isolated.Bind(Id('c'));
            var actual = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + offset;
            isolated.Sample(Id('c'), actual, 1000, 1000);
            Check(isolated.Now == actual / 1000, "authenticated time tolerates either direction of local wall-clock skew");
        }
        // A held poll: the server waited 8 seconds and the network took 100 ms.
        var heldClock = new DesktopServerClock(() => 100000, 1000); heldClock.Bind(Id('a'));
        heldClock.SampleHeld(Id('a'), serverMilliseconds, 91900, 100000, 8000);
        Check(heldClock.Now == (serverMilliseconds + 100) / 1000 && heldClock.Now != (serverMilliseconds + 8100) / 1000,
            "a held poll charges only the network part of its round trip, so waiting never moves the task clock");
        foreach (var bad in new[] { new long[] { 91900, 100000, 9000 }, new long[] { 91900, 100000, -1 }, new long[] { 30000, 100000, 60001 },
            new long[] { 95800, 100000, 1000 }, new long[] { 100000, 91900, 0 } })
        {
            var refused = false;
            try { heldClock.SampleHeld(Id('a'), serverMilliseconds, bad[0], bad[1], bad[2]); } catch (InvalidOperationException) { refused = true; }
            Check(refused && heldClock.Now == (serverMilliseconds + 100) / 1000, "a wait longer than the round trip, out of range, or hiding a slow network is refused without moving the clock");
        }
        Func<Dictionary<string, object>, Dictionary<string, object>> reply = clock => new Dictionary<string, object> { ["ok"] = true, ["state"] = "active", ["desktop_clock"] = clock };
        Check(WireValidation.Reply(reply(new Dictionary<string, object> { ["version"] = 1, ["server_unix_ms"] = serverMilliseconds, ["held_ms"] = 8000 }))
            && WireValidation.Reply(reply(new Dictionary<string, object> { ["version"] = 1, ["server_unix_ms"] = serverMilliseconds })),
            "the desktop clock of a held poll may say how long the server waited");
        foreach (var clock in new[] { new Dictionary<string, object> { ["version"] = 1, ["server_unix_ms"] = serverMilliseconds, ["held_ms"] = "8000" },
            new Dictionary<string, object> { ["version"] = 1, ["server_unix_ms"] = serverMilliseconds, ["other"] = 1 },
            new Dictionary<string, object> { ["version"] = 1, ["server_unix_ms"] = serverMilliseconds, ["held_ms"] = 8000, ["other"] = 1 } })
            Check(!WireValidation.Reply(reply(clock)), "any other clock field is refused");
        Check(!WireValidation.Reply(new Dictionary<string, object> { ["ok"] = true, ["state"] = "claimed",
            ["shell_clock"] = new Dictionary<string, object> { ["version"] = 1, ["server_unix_ms"] = serverMilliseconds, ["held_ms"] = 8000 } }),
            "only the desktop clock may carry a wait");
        Check(WireValidation.Reply(new Dictionary<string, object> { ["ok"] = true, ["state"] = "active", ["again"] = true })
            && !WireValidation.Reply(new Dictionary<string, object> { ["ok"] = true, ["state"] = "active", ["again"] = "true" })
            && !WireValidation.Reply(new Dictionary<string, object> { ["ok"] = true, ["state"] = "active", ["again"] = 1 }),
            "a held poll may say again, and only as a plain true or false");

        // The v2 command and its result.
        var read = new CuaObserve { params_json = "{\"name\":\"get_window_state\",\"arguments\":{}}", settle_ms = 350 };
        CuaCommand V2(CuaObserve observe = null) { var c = Command(); c.contract = CuaCommand.VersionV2; c.observe = observe; return c; }
        Check(V2().Valid(Grant(), Now) && V2(read).Valid(Grant(), Now) && Command().Valid(Grant(), Now), "a v2 command is valid with or without its read, and v1 is unchanged");
        var withRead = Command(); withRead.observe = read;
        Check(!withRead.Valid(Grant(), Now), "a v1 command cannot carry a read");
        var listed = V2(read); listed.method = "tools/list";
        Check(!listed.Valid(Grant(), Now), "only a tool call can carry a read");
        foreach (var bad in new[] { new CuaObserve { params_json = null, settle_ms = 0 }, new CuaObserve { params_json = "{}", settle_ms = -1 },
            new CuaObserve { params_json = "{}", settle_ms = 3001 }, new CuaObserve { params_json = new string('x', 60001), settle_ms = 0 } })
            Check(!V2(bad).Valid(Grant(), Now), "an unusable read makes the whole command invalid");
        Dictionary<string, object> wire(string contract) => new Dictionary<string, object> { ["contract"] = contract, ["session_id"] = Id('a'), ["task_id"] = Id('b'),
            ["epoch"] = Id('d'), ["action_id"] = Id('e'), ["method"] = "tools/call", ["params_json"] = "{}", ["expires_at"] = Now + 60,
            ["permissions"] = new Dictionary<string, object> { ["browser"] = true, ["desktop"] = true, ["launch"] = true } };
        var readWire = new Dictionary<string, object> { ["params_json"] = "{}", ["settle_ms"] = 350 };
        var v2Wire = wire(CuaCommand.VersionV2); v2Wire["observe"] = readWire;
        var v2None = wire(CuaCommand.VersionV2); v2None["observe"] = null;
        Check(CuaCommand.Wire(wire(CuaCommand.Version)) && CuaCommand.Wire(v2Wire) && CuaCommand.Wire(v2None), "both command shapes are accepted on the wire");
        var v1Read = wire(CuaCommand.Version); v1Read["observe"] = readWire;
        var v2Extra = wire(CuaCommand.VersionV2); v2Extra["observe"] = null; v2Extra["untrusted"] = true;
        var v2BadRead = wire(CuaCommand.VersionV2); v2BadRead["observe"] = new Dictionary<string, object> { ["params_json"] = "{}", ["settle_ms"] = "350" };
        Check(!CuaCommand.Wire(wire(CuaCommand.VersionV2)) && !CuaCommand.Wire(v1Read) && !CuaCommand.Wire(v2Extra) && !CuaCommand.Wire(v2BadRead),
            "a v2 command must name its read, a v1 command must not, and nothing else may ride along");
        var answer = new Dictionary<string, object> { ["isError"] = false };
        var plain = CuaResult.For(Command(), "returned", answer); plain.Observation = answer;
        Check(plain.contract == CuaCommand.Version && plain.Wire().Count == 9 && !plain.Wire().ContainsKey("observation"),
            "a v1 result keeps its nine fields and never gains an observation");
        var both = CuaResult.For(V2(read), "returned", answer); both.Observation = answer;
        Check(both.contract == CuaCommand.VersionV2 && both.Wire().Count == 10 && ReferenceEquals(both.Wire()["observation"], answer)
            && ReferenceEquals(both.Wire()["response"], answer), "a v2 result answers in its command's contract and carries the read");
        var uncertain = CuaResult.For(V2(read), "unknown", reason: "cua_interrupted"); uncertain.Observation = answer;
        Check(uncertain.Wire().ContainsKey("observation") && uncertain.Wire()["observation"] == null && uncertain.Wire()["response"] == null,
            "a result that did not return never carries a read");

        var gate = new SessionGate(); var expected = Grant(); gate.StartAuthorizedTask(expected, Now);
        expected.epoch = Id('f'); Check(gate.Grant.epoch == Id('d'), "grant is copied, not model mutable");
        expected = gate.Grant;
        var command = Command(); Check(gate.ClaimCua(command, Now) == null, "bound Cua intent claims once");
        Check(gate.ClaimCua(command, Now) == "action_already_claimed", "lost result cannot replay driver call");
        foreach (var change in new Action<CuaCommand>[] { c => c.session_id = Id('f'), c => c.task_id = Id('f'),
            c => c.epoch = Id('f'), c => c.contract = DesktopContract.ControlVersion, c => c.expires_at = Now,
            c => c.expires_at = Now + 61, c => c.method = "initialize", c => c.params_json = new string('x', 60001) })
        { var invalid = Command(); invalid.action_id = Id('f'); change(invalid); Check(gate.ClaimCua(invalid, Now) == "invalid_cua_request", "binding, lifetime and transport restriction"); }
        Check(gate.InterruptConnection(expected), "presence interruption retains exact task");
        var revision = gate.ConnectionRevision;
        command.action_id = Id('f'); Check(gate.ClaimCua(command, Now) == "inactive", "no dispatch during unverified connection");
        gate.InterruptConnection(expected);
        Check(!gate.RestoreConnection(expected, Now, revision), "stale successful lease cannot restore newer interruption");
        Check(gate.RestoreConnection(expected, Now, gate.ConnectionRevision), "current exact lease restores connection");
        Check(gate.ClaimCua(command, Now) == null, "fresh intent can proceed after restored connection");
        var ended = false; gate.Stopped += (g, r) => ended = g.task_id == expected.task_id && r == "native_stop";
        gate.Stop("native_stop"); Check(ended && !gate.Active && gate.ClaimCua(Command(), Now) == "inactive", "explicit Stop revokes local task before callback");
        Check(!gate.RestoreConnection(expected, Now, gate.ConnectionRevision), "late lease cannot revive Stop");
        gate.StartAuthorizedTask(Grant(), Now);
        for (var i = 0; i < DesktopContract.MaxActions; i++)
        { command = Command(); command.action_id = i.ToString("x32"); Check(gate.ClaimCua(command, Now) == null, "bounded task accepts each new intent"); }
        Check(gate.ClaimCua(Command(), Now) == "step_limit", "finite task budget remains enforced");
        Check(!gate.CanObserve(Now + 300), "task expires without trusting local wall time");
        Console.WriteLine("PASS " + assertions + " task authority, connection and Cua contract assertions");
    }

    private static void SessionEndCases()
    {
        foreach (var reason in Enumerable.Range(0, 7))
            Check(SessionEnd.HideOnClose(reason, false) == (reason == 3) && !SessionEnd.HideOnClose(reason, true),
                "only user close hides a running window");
        Check(SessionEnd.Classify(0x11, IntPtr.Zero) == SessionMessage.Query, "session query");
        Check(SessionEnd.Classify(0x16, IntPtr.Zero) == SessionMessage.Cancelled, "session continues");
        Check(SessionEnd.Classify(0x16, new IntPtr(1)) == SessionMessage.End, "session ends");
        Check(SessionEnd.Classify(0x10, new IntPtr(1)) == SessionMessage.Other, "ordinary close");
        Check(SessionEnd.Remaining(0) == 1500 && SessionEnd.Remaining(1501) == 1499
            && SessionEnd.Remaining(3000) == 0 && SessionEnd.Remaining(long.MaxValue) == 0,
            "parallel wait fits the total budget");
        Check(SessionEnd.WatchdogDelay(0) == 4000 && SessionEnd.WatchdogDelay(3000) == 1000
            && SessionEnd.WatchdogDelay(4001) == 0, "watchdog allows final disposal");

        var grant = Grant();
        var sent = new Dictionary<string, object>();
        var validDeadline = true;
        using var deadline = new System.Threading.CancellationTokenSource();
        SessionEnd.Farewell((operation, data, token) =>
        {
            sent.Add(operation, data);
            validDeadline &= token == deadline.Token;
            if (operation == "stop") throw new InvalidOperationException();
            return Task.CompletedTask;
        }, grant, Id('e'), Id('f'), deadline.Token).GetAwaiter().GetResult();
        Check(validDeadline, "farewell uses its own deadline");
        Check(sent.Count == 2 && sent["stop"].Equals(new { grant.task_id, grant.epoch, reason = "companion_closed" })
            && sent["shell_stop"].Equals(new { action_id = Id('e'), fingerprint = Id('f') }),
            "independent stop notices without a completion or pause");
        sent.Clear();
        SessionEnd.Farewell((operation, data, token) => { sent.Add(operation, data); return Task.CompletedTask; },
            null, null, null, deadline.Token).GetAwaiter().GetResult();
        Check(sent.Count == 0, "idle exit needs no notices");
    }

    private static void PairingLifetimeCases()
    {
        ConnectionLease Renewal(long now, long expires) => new ConnectionLease {
            version = 1, pairing_id = Id('a'), server_unix_ms = now * 1000, expires_at = expires };
        var end = Now + 8 * 3600;
        var staff = new PairingLifetime(Id('a'), Now + 1800, Now);
        for (var now = Now + 1200; now < end; now += 1200)
            staff.Accept(Renewal(now, Math.Min(now + 1800, end)), now, 100);
        Check(staff.ExpiresAt == end, "the server can end renewals at eight hours");
        try { staff.Accept(Renewal(end, end + 1800), end, 0); Check(false, "revived an expired staff pairing"); }
        catch (InvalidOperationException error) { Check(error.Message == "pairing_expired", "staff pairing expires at exactly eight hours"); }

        var lifetime = new PairingLifetime(Id('a'), Now + 1800, Now);
        for (var elapsed = 1200; elapsed <= 30 * 86400; elapsed += 1200)
        {
            var now = Now + elapsed;
            lifetime.Accept(Renewal(now, now + 1800), now, 3000);
            Check(lifetime.ExpiresAt == now + 1800, "server renewal after " + elapsed + " seconds");
        }
        var last = Now + 30 * 86400;
        foreach (var roundTrip in new[] { -1, 3001 })
        {
            try { lifetime.Accept(Renewal(last, last + 1700), last, roundTrip); Check(false, "invalid round trip accepted"); }
            catch (InvalidOperationException error)
            { Check(error.Message == "connection_lease_invalid" && lifetime.ExpiresAt == last + 1800, "round trip bound still applies after renewal"); }
        }
    }

    private static void ResumeCases()
    {
        foreach (var error in new Exception[] { new System.Net.Http.HttpRequestException("service_temporarily_unavailable"),
            new TaskCanceledException(), new System.IO.IOException(), new InvalidOperationException("desktop_clock_invalid") })
        {
            Check(CompanionLaunch.ResumeAfter(error.Message, false, true, error) == Resume.Reconnect, "temporary Connect failure uses the retry schedule");
            Check(CompanionLaunch.ResumeAfter(error.Message, true, false, error) == Resume.None, "temporary failures outside Connect do not start a new pairing");
        }
        foreach (var reason in new[] { "revoked", "signed_out", "unauthorized", "device_reassigned", "invalid_response",
            "connection_lease_invalid", "service_temporarily_unavailable", "unknown" })
            Check(CompanionLaunch.ResumeAfter(reason, false, true, new InvalidOperationException(reason)) == Resume.None,
                "a refusal or unknown word is not a temporary transport failure: " + reason);
        foreach (var reason in new[] { "pairing_expired", "expired", "session_expired" })
        {
            Check(CompanionLaunch.ResumeAfter(reason, true, false) == Resume.Reconnect, "signed-in lapse reconnects: " + reason);
            Check(CompanionLaunch.ResumeAfter(reason, false, false) == Resume.SignIn, "unsigned lapse waits for the person: " + reason);
        }
        foreach (var reason in new[] { "broker_unavailable", "pairing_agent_unavailable", "pairing_unavailable",
            "pairing_backend_unavailable", "pairing_timeout" })
        {
            Check(CompanionLaunch.ResumeAfter(reason, false, true) == Resume.Reconnect, "temporary Connect failure retries: " + reason);
            Check(CompanionLaunch.ResumeAfter(reason, true, false) == Resume.None, "only a failed Connect retries: " + reason);
        }
        foreach (var reason in new[] { "revoked", "unauthorized", "signed_out", "actor_unavailable", "device_reassigned",
            "device_unavailable", "tenant_mismatch", "customer_unavailable", "customer_access_changed", "customer_other",
            "unsupported_platform", "native_pairing_changed", "invalid_response", "connection_lease_invalid", "redirect_refused",
            "response_too_large", "peer_signature", "peer_publisher", "peer_path", "peer_session", "peer_unreadable",
            "peer_file", "peer_reparse", "peer_service", "broker_unverified", "pairing_invalid", "pairing_identity_unavailable",
            "capability_disabled", "webview_unavailable", "rate_limit", "companion_closed", "unknown", "expired\n", "", null })
            foreach (var paired in new[] { false, true })
                foreach (var failed in new[] { false, true })
                    Check(CompanionLaunch.ResumeAfter(reason, paired, failed) == Resume.None, "never automatically resume: " + reason);

        Check(CompanionLaunch.RefreshSignIn(Resume.SignIn, false, false, 0), "opening the window starts a waiting sign-in");
        Check(!CompanionLaunch.RefreshSignIn(Resume.None, false, false, 300000)
            && !CompanionLaunch.RefreshSignIn(Resume.Reconnect, false, false, 300000), "opening cannot undo a disconnect or skip a retry delay");
        Check(!CompanionLaunch.RefreshSignIn(Resume.None, true, false, 240000)
            && CompanionLaunch.RefreshSignIn(Resume.None, true, false, 240001), "only refresh a sign-in page over four minutes old");
        Check(!CompanionLaunch.RefreshSignIn(Resume.None, true, true, 300000), "a sign-in that finished while waiting must be kept");
        foreach (var reason in new[] { "revoked", "unauthorized", "device_reassigned", "customer_access_changed",
            "invalid_response", "native_pairing_changed", "connection_lease_invalid" })
        {
            Check(CompanionLaunch.RejectsCurrentPairing(reason, Id('a'), Id('a')), "an authority or integrity failure applies even on a task reply: " + reason);
            Check(!CompanionLaunch.RejectsCurrentPairing(reason, Id('a'), Id('b')), "a late failure cannot end a new pairing: " + reason);
        }
        foreach (var reason in new[] { "expired", "pairing_expired", "session_expired", "task_changed", "action_expired", "unknown" })
            Check(!CompanionLaunch.RejectsCurrentPairing(reason, Id('a'), Id('a')), "a task end or time lapse is not a revocation: " + reason);
    }

    private static void ReconnectScheduleCases()
    {
        var schedule = new ReconnectSchedule();
        long now = 0;
        Check(schedule.Due(now) && !schedule.Exhausted, "a lapse can reconnect on the next check");
        foreach (var seconds in new[] { 5, 15, 30, 60, 120, 300, 300, 300, 300, 300 })
        {
            schedule.Failed(now);
            Check(schedule.RetryStatus(now) == "reconnecting", "ordinary retry delays keep the reconnecting message");
            now += seconds * 1000;
            Check(!schedule.Exhausted && !schedule.Due(now - 1) && schedule.Due(now), "retry delay in seconds: " + seconds);
        }
        schedule.Failed(now);
        Check(schedule.Exhausted && !schedule.Due(now + 86400000), "no more retries after the last attempt fails");
        schedule.ResetFailures();
        Check(!schedule.Exhausted && schedule.Due(now), "the button resets exhausted retries");

        schedule.Connected(now);
        Check(schedule.RetryStatus(now + 599999) == "reconnect_failed" && schedule.RetryStatus(now + 600000) == "reconnecting",
            "show the manual reconnect message until the ten-minute floor lifts");
        Check(!schedule.Due(now + 599999) && schedule.Due(now + 600000), "ten minutes between automatic connections");
        schedule.Connected(now + 600000);
        schedule.ResetFailures();
        Check(schedule.RetryStatus(now + 3599999) == "reconnect_failed" && schedule.RetryStatus(now + 3600000) == "reconnecting"
            && CompanionLaunch.ConnectButton(Resume.Reconnect) == "Reconnect Westy", "the hourly cap leaves the button available");
        Check(!schedule.Due(now + 3599999) && schedule.Due(now + 3600000), "only two automatic handoffs per rolling hour, even across a click");
        schedule.Connected(now + 3600000);
        Check(!schedule.Due(now + 4199999) && schedule.Due(now + 4200000), "the second handoff still counts in the next hour");
        schedule.Failed(now + 4200000);
        Check(!schedule.Due(now + 4204999) && schedule.Due(now + 4205000), "failure delays restart after success");
    }

    private static void ConnectionMessageCases()
    {
        Check(CompanionLaunch.ConnectionMessage("reconnecting") == "Westy lost its connection and is reconnecting. Nothing will be repeated.",
            "automatic reconnection explains that work is not repeated");
        Check(CompanionLaunch.ConnectionMessage("reconnect_failed") == "Westy couldn't reconnect. Check your internet connection, then choose Reconnect Westy. Computer control is off; nothing will be repeated.",
            "exhausted retries explain the button");
        Check(CompanionLaunch.ConnectionMessage("sign_in_needed") == "Sign in to use Westy on this computer.", "unsigned pairing rests at sign-in");
        Check(CompanionLaunch.ConnectButton(Resume.SignIn) == "Sign in to Westy" && CompanionLaunch.ConnectButton(Resume.None) == "Reconnect Westy",
            "resting sign-in and exhausted retries have different buttons");
        Check(CompanionLaunch.ConnectionMessage("connection_lease_invalid") == "Westy's connection check failed. Choose Reconnect Westy to continue. Computer control is off; nothing will be repeated.",
            "lease refusal explains the failed check");
        Check(CompanionLaunch.IdleStatus(false, false, false, "checking", true) == "Westy was disconnected for a while, so it needs you to sign in again.",
            "an unsigned connection after a lapse explains why sign-in is needed");
        Check(CompanionLaunch.IdleStatus(false, false, false, "checking") == "Waiting for sign-in to finish in this Westy window.",
            "first sign-in keeps its message");
        Check(CompanionLaunch.IdleStatus(true, false, true, "ready", true) == CompanionLaunch.IdleStatus(true, false, true, "ready"),
            "a previous lapse cannot hide a pause after sign-in");
        Check(CompanionLaunch.SignedOutTooltip == "Westy Companion - signed out", "tray shows signed-out state");
    }

    private static void DisconnectDiagnosticCases()
    {
        foreach (var reason in new[] { "pairing_expired", "expired", "session_expired" })
            Check(CompanionDiagnostics.DisconnectClass(reason) == "expired", "connection expired: " + reason);
        foreach (var reason in new[] { "revoked", "unauthorized", "actor_unavailable", "device_reassigned", "device_unavailable",
            "tenant_mismatch", "customer_unavailable", "customer_access_changed" })
            Check(CompanionDiagnostics.DisconnectClass(reason) == "revoked", "authority ended: " + reason);
        Check(CompanionDiagnostics.DisconnectClass("connection_lease_invalid") == "lease_refused", "lease refusal is distinct");
        foreach (var reason in new[] { "invalid_response", "native_pairing_changed", "webview_unavailable", "unknown\ntext", "", null })
            Check(CompanionDiagnostics.DisconnectClass(reason) == "ended", "other endings have one fixed label");
        foreach (var reason in new[] { "expired", "revoked", "lease_refused", "ended", "reconnecting", "reconnected", "reconnect_failed", "sign_in_needed" })
            Check(CompanionDiagnostics.Format("connect", reason, ageSeconds: 42).EndsWith(" operation=connect reason=" + reason + " age_s=42"),
                "diagnostic keeps the fixed class and whole seconds: " + reason);
        Check(CompanionDiagnostics.Format("connection", "ended", ageSeconds: 0).EndsWith(" operation=connection reason=ended age_s=0"),
            "a connection can end in the first second");
        Check(CompanionDiagnostics.Format("unknown\noperation", "unknown\nreason").EndsWith(" operation=other reason=unclassified"),
            "untrusted content and absent age are omitted");
    }

    private static void ChatWindowSizeCases()
    {
        void CheckTarget(int width, int height, int dpi, int expectedWidth, int expectedHeight)
        {
            var target = ChatWindowSize.Target(new Rectangle(0, 0, width, height), dpi);
            Check(target == new Size(expectedWidth, expectedHeight), "chat target for " + width + "x" + height + " at " + dpi + " DPI: " + target);
        }
        CheckTarget(1920, 1040, 96, 576, 884);
        CheckTarget(1366, 728, 96, 480, 640);
        CheckTarget(2560, 1400, 96, 640, 900);
        CheckTarget(800, 600, 96, 480, 568);
        CheckTarget(400, 300, 96, 368, 268);
        CheckTarget(2880, 1560, 144, 864, 1326);
        CheckTarget(600, 450, 144, 552, 402);
        CheckTarget(400, 300, 100, 366, 266);
        CheckTarget(1920, 1040, 72, 576, 884);
        CheckTarget(24, 16, 96, 1, 1);

        var area = new Rectangle(0, 0, 1920, 1040);
        var target = new Size(576, 884);
        var welcome = new Rectangle(area.Right - 16 - 436, area.Bottom - 16 - 679, 436, 679);
        var chat = ChatWindowSize.Grow(welcome, target, area);
        Check(chat.Size == target && chat.Right == welcome.Right && chat.Bottom == welcome.Bottom,
            "the chat grows from the welcome window's right and bottom edges");
        var large = new Rectangle(120, 40, 700, 950);
        Check(ChatWindowSize.Grow(large, target, area) == large, "a window already large enough keeps its bounds");
        var wide = new Rectangle(900, 350, 700, 600);
        Check(ChatWindowSize.Grow(wide, target, area) == new Rectangle(900, wide.Bottom - 884, 700, 884),
            "a wide window grows only in height");
        var otherScreen = new Rectangle(-1600, -900, 1366, 728);
        var nearCorner = new Rectangle(otherScreen.Left + 20, otherScreen.Top + 12, 436, 600);
        var smallTarget = new Size(480, 640);
        Check(ChatWindowSize.Grow(nearCorner, smallTarget, otherScreen) == new Rectangle(otherScreen.Location, smallTarget),
            "growth near the top left shifts the full chat inside its monitor");
        Check(ChatWindowSize.Grow(nearCorner, new Size(1800, 1200), otherScreen) == otherScreen,
            "a target larger than the work area fills that area at its own origin");
    }
}
