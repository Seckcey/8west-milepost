using System;
using System.Globalization;
using System.IO;
using System.Text;
using EightWest.Agent;
using Link = EightWest.Agent.FronteraTunnelForeground;

internal static class FronteraTunnelForegroundTests
{
    private const string Attempt = "101112131415161718191a1b1c1d1e1f";
    private const string Kx = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU";
    private const string Sign = "dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";
    private const string Control = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    private const string Media = "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE";
    private const long VerifyUnix = 1797264000000;
    private const long FixtureHardExpiry = 1797264030000;
    private static readonly string[] Vectors = File.ReadAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
        "fixtures", "foreground-v2.txt"));
    private static int _checked;

    internal static int Run()
    {
        _checked = 0;
        GoldenTranscript();
        AdmissionAndClocks();
        DelayedChecks();
        ProtocolErrors();
        PreparationAndStop();
        AuthorizationAndCapacity();
        ConsolePeer();
        return _checked;
    }

    private static void GoldenTranscript()
    {
        Check(Vectors.Length == 16, "exact golden transcript");
        for (var i = 0; i < Vectors.Length; i++)
        {
            Check(Link.TryDecode(Vector(i), out var frame)
                && Link.TryEncode(frame.Type, frame.Nonce, frame.Fields.Length == 0 ? null : string.Join(" ", frame.Fields), out var wire)
                && Text(wire) == Text(Vector(i)), "canonical golden frame " + i);
        }

        var link = Bind(expires: 2500);
        MatchRequest(link, Link.Kind.Hello, 1, 120, 0);
        Accept(link, 1, 121);
        MatchRequest(link, Link.Kind.Check, 2, 130, 2);
        Accept(link, 3, 131);
        MatchRequest(link, Link.Kind.Prepare, 3, 140, 4);
        Accept(link, 5, 141);
        MatchRequest(link, Link.Kind.Check, 4, 1000, 6);
        Accept(link, 7, 1001);
        Check(link.State == Link.Phase.Preparing, "PENDING preserves asynchronous preparation");
        MatchRequest(link, Link.Kind.Check, 5, 2000, 8);
        Accept(link, 9, 2001);
        Check(link.State == Link.Phase.Prepared && link.Kx == Kx && link.Sign == Sign, "freeze prepared keys");
        MatchRequest(link, Link.Kind.Begin, 6, 2100, 10, Grant(verified: 2020));
        Accept(link, 11, 2101);
        Check(link.State == Link.Phase.Active
            && !link.TryRequest(Link.Kind.Begin, Nonce(21), Good(), 2102, out _, Grant(verified: 2020)), "only one BEGIN");
        MatchRequest(link, Link.Kind.Check, 7, 3010, 12);
        Accept(link, 13, 3011);
        Check(link.TryReceive(Vector(14), Good(visible: false, stopVisible: false), 3020, out var ack)
            && Text(ack) == Text(Vector(15)) && link.State == Link.Phase.Stopped
            && !link.TryReceive(Vector(14), Good(), 3021, out _), "STOP revokes and ACK echoes exactly once");
    }

    // The restricted media peer in session 0. It shows nothing, so it is bound to its process and pipe, and a desktop helper can
    // never stand in for it or the other way round.
    private static void ConsolePeer()
    {
        Link.Peer Peer(uint process = 42, long connected = 110, long authenticated = 111, bool trusted = true, bool alive = true, string connection = null)
            => Link.Peer.ForConsole(connection ?? Good().Connection, process, connected, authenticated, trusted, alive);
        Link.Launch Start(long expires = 2500) => Link.Launch.ForConsole(Attempt, 42, 100, expires);
        Check(!Link.TryBind(Start(), Good(process: 42), 112, out _), "a desktop helper is not the console peer");
        Check(!Link.TryBind(Launch(), Peer(process: Good().Process), 112, out _), "nor is the console peer a desktop helper");
        Check(!Link.TryBind(new Link.Launch(Attempt, 42, 0, 100, 2500), Peer(), 112, out _), "a launch without a session is not a console launch by accident");
        Check(!Link.TryBind(Start(), new Link.Peer(Good().Connection, 42, 0, 0, 110, 111, true, true, true, true), 112, out _), "nor is a peer without a session");
        foreach (var wrong in new[] { Peer(process: 43), Peer(connected: 99), Peer(authenticated: 100), Peer(authenticated: 113), Peer(trusted: false), Peer(alive: false), Peer(connection: new string('0', 32)) })
            Check(!Link.TryBind(Start(), wrong, 112, out _), "another console peer is refused");
        var launch = Start();
        Check(Link.TryBind(launch, Peer(), 112, out var link) && !Link.TryBind(launch, Peer(), 112, out _), "the verified one is bound once");
        Check(link.TryRequest(Link.Kind.Hello, Nonce(1), Peer(), 120, out _), "and is asked like any other");
        Check(link.TryReceive(Vector(1), Peer(), 121, out _) && link.TryRequest(Link.Kind.Check, Nonce(2), Peer(), 130, out _) && link.TryReceive(Vector(3), Peer(), 131, out _) && link.State == Link.Phase.Ready, "and follows the same steps");
        Check(link.Observe(Peer(), 2129) && !link.Observe(Peer(), 2130), "with the same limits");
        foreach (var change in new[] { Peer(alive: false), Peer(process: 43), Peer(connection: Nonce(77)), Peer(authenticated: 112), Good() })
        {
            Check(Link.TryBind(Start(), Peer(), 112, out var other) && other.Observe(Peer(), 113) && !other.Observe(change, 114) && !other.Observe(Peer(), 115), "a peer that ends or changes ends the link for good");
        }
    }

    private static void AdmissionAndClocks()
    {
        var launch = Launch();
        Check(!Link.TryBind(launch, Good(authenticated: 100, connected: 100), 112, out _), "post-dispatch authentication required");
        Check(!Link.TryBind(launch, Good(process: 9), 112, out _), "expected process required");
        Check(!Link.TryBind(launch, Good(console: 9), 112, out _), "current interactive session required");
        foreach (var session in new[] { 0u, uint.MaxValue })
        {
            Check(!Link.TryBind(Launch(session: session), Good(session: session, console: session), 112, out _),
                "invalid console session cannot bind even when all session IDs match");
        }
        Check(!Link.TryBind(launch, Good(trusted: false), 112, out _), "trusted peer required");
        Check(!Link.TryBind(launch, Good(onDemand: false), 112, out _), "manual window cannot consume launch");
        Check(!Link.TryBind(launch, Good(stopVisible: false), 112, out _), "visible Stop required for admission");
        Check(!Link.TryBind(launch, Good(), 5110, out _), "exclusive startup boundary");
        Check(!Link.TryBind(Launch(150), Good(), 150, out _), "request expires during admission");
        Check(Link.TryBind(launch, Good(), 112, out _) && !Link.TryBind(launch, Good(), 112, out _), "only one bound peer");

        var latePeer = Good(connected: 5000, authenticated: 5010);
        Check(Link.TryBind(Launch(), latePeer, 5015, out var late) && late.Observe(latePeer, 9999)
            && !late.Observe(latePeer, 10000), "startup clock begins at the connection and stays separate from dispatch");

        var link = Bind();
        Check(link.Observe(Good(), 5109) && !link.Observe(Good(), 5110), "startup cannot extend without first visible receipt");
        link = Ready();
        Check(link.Observe(Good(), 2129) && !link.Observe(Good(), 2130), "visibility expires exactly at two seconds from send");
        link = Ready();
        Check(!link.Observe(Good(connection: Nonce(1001)), 132), "different connected identity retires link");
        link = Ready();
        Check(!link.Observe(Good(connected: 109), 132), "same connection token with different admission time rejected");
        link = Ready();
        Check(!link.Observe(Good(), 130) && !link.Observe(Good(), 140), "clock rollback closes permanently");
    }

    private static void DelayedChecks()
    {
        var link = Bind();
        MatchRequest(link, Link.Kind.Hello, 1, 120, 0);
        Accept(link, 1, 121);
        MatchRequest(link, Link.Kind.Check, 2, 130, 2);
        Accept(link, 3, 1950);
        Check(link.Observe(Good(), 2129) && !link.Observe(Good(), 2130),
            "delayed VISIBLE expires from the CHECK send");

        link = Preparing();
        MatchRequest(link, Link.Kind.Check, 4, 1000, 6);
        Accept(link, 7, 2000);
        Check(link.State == Link.Phase.Preparing && link.Observe(Good(), 2999) && !link.Observe(Good(), 3000),
            "delayed PENDING expires from the CHECK send");

        link = Preparing();
        MatchRequest(link, Link.Kind.Check, 5, 1000, 8);
        Accept(link, 9, 2000);
        Check(link.State == Link.Phase.Prepared && link.Observe(Good(), 2999) && !link.Observe(Good(), 3000),
            "delayed PREPARED expires from the CHECK send");

        link = Prepared();
        MatchRequest(link, Link.Kind.Begin, 6, 1200, 10, Grant(1100));
        Accept(link, 11, 1201);
        MatchRequest(link, Link.Kind.Check, 7, 2000, 12);
        Accept(link, 13, 2900);
        Check(link.State == Link.Phase.Active && link.Observe(Good(), 3999) && !link.Observe(Good(), 4000),
            "delayed active VISIBLE expires from the CHECK send");

        link = Ready();
        Check(link.TryRequest(Link.Kind.Check, Nonce(10), Good(), 2000, out _)
            && link.Observe(Good(), 2129)
            && !link.TryReceive(Encode(Link.Kind.Visible, 10), Good(), 2130, out _)
            && link.State == Link.Phase.Stopped, "a pending CHECK cannot extend the prior deadline");
    }

    private static void ProtocolErrors()
    {
        foreach (var invalid in new[]
        {
            "FRONTERA-REQUEST-1\n", "FRONTERA-SESSION-1\n", Vectors[0], Vectors[0] + "\r\n",
            Vectors[0] + "\n" + Vectors[2] + "\n", Vectors[0] + " extra\n",
            Vectors[0].Replace(" HELLO ", "  HELLO ") + "\n", Vectors[0].Replace("0001", "0000") + "\n",
            Vectors[0].Replace("0001", "000A") + "\n", Vectors[0].Replace("HELLO", "hello") + "\n",
            Vectors[9].Replace(Sign, Kx) + "\n", Vectors[9].Replace(Kx, Kx.Substring(0, Kx.Length - 1) + "V") + "\n",
            Vectors[10].Replace(" HOST ", " VIEWER ") + "\n", Vectors[10].Replace(Media, Control) + "\n",
            Vectors[10].Replace("8443", "8443\0") + "\n", Vectors[10].Replace("1797264030000", "01797264030000") + "\n",
            Vectors[10].Replace("relay.frontera.test:8443", "viewer.frontera.test:8443") + "\n",
            Vectors[10].Replace("1797264030000", "9223372036854775808") + "\n",
            new string('x', 4096) + "\n",
        })
            Check(!Link.TryDecode(Bytes(invalid), out _), "reject malformed or noncanonical frame");
        var nonAscii = Vector(0);
        nonAscii[0] = 0xff;
        Check(!Link.TryDecode(nonAscii, out _), "non-ASCII wire is rejected");

        var link = Bind();
        Check(!link.TryRequest(Link.Kind.Prepare, Nonce(3), Good(), 119, out _), "PREPARE prohibited before greeting");
        MatchRequest(link, Link.Kind.Hello, 1, 120, 0);
        Check(!link.TryRequest(Link.Kind.Check, Nonce(2), Good(), 121, out _), "only one outstanding request");
        Check(!link.TryReceive(Vector(3), Good(), 121, out _) && link.State == Link.Phase.Stopped, "out-of-order response closes link");
        link = Bind();
        MatchRequest(link, Link.Kind.Hello, 1, 120, 0);
        Check(!link.TryReceive(Encode(Link.Kind.HelloAck, 2), Good(), 121, out _), "mismatched response nonce");
        link = Ready();
        Check(!link.TryReceive(Vector(3), Good(), 132, out _) && link.State == Link.Phase.Stopped,
            "unsolicited replay of the last valid response");
        link = Ready();
        Check(!link.TryRequest(Link.Kind.Check, Nonce(2), Good(), 132, out _) && link.State == Link.Phase.Stopped,
            "locally reused nonce is rejected and closes before send");
        link = Bind();
        MatchRequest(link, Link.Kind.Hello, 1, 120, 0);
        Check(!link.TryReceive(Vector(1), Good(), 2120, out _), "exclusive deadline for outstanding response");
    }

    private static void PreparationAndStop()
    {
        var link = Preparing();
        MatchRequest(link, Link.Kind.Check, 4, 1000, 6);
        Accept(link, 7, 1001);
        Check(link.Observe(Good(), 2999) && !link.Observe(Good(), 3000), "PENDING renews visibility but only for two seconds");
        link = Preparing();
        MatchRequest(link, Link.Kind.Check, 5, 1000, 8);
        Check(link.TryReceive(Vector(14), Good(), 1001, out var stopAck) && Text(stopAck) == Text(Vector(15))
            && !link.TryReceive(Vector(9), Good(), 1002, out _)
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1003, out _, Grant(1001))
            && link.Kx == null && link.Sign == null, "STOP defeats late prepared work and local BEGIN");
        link = Preparing();
        Check(!link.Observe(Good(stopVisible: false), 800) && !link.TryReceive(Vector(9), Good(), 801, out _),
            "hidden Stop during preparation terminally revokes");

        link = Prepared();
        MatchRequest(link, Link.Kind.Begin, 6, 1200, 10, Grant(1100));
        Check(link.TryReceive(Vector(14), Good(), 1201, out var beginStopAck) && Text(beginStopAck) == Text(Vector(15))
            && !link.TryReceive(Vector(11), Good(), 1202, out _)
            && link.State == Link.Phase.Stopped, "STOP preempts a pending BEGIN acknowledgement");

        link = Prepared();
        Check(link.TryRequest(Link.Kind.Check, Nonce(6), Good(), 1500, out _)
            && !link.TryReceive(Encode(Link.Kind.Pending, 6), Good(), 1501, out _),
            "prepared phase rejects downgrade to pending");
        link = Prepared();
        Check(link.TryRequest(Link.Kind.Check, Nonce(6), Good(), 1500, out _)
            && !link.TryReceive(Encode(Link.Kind.Prepared, 6, Sign + " " + Kx), Good(), 1501, out _),
            "prepared phase rejects key substitution");
    }

    private static void AuthorizationAndCapacity()
    {
        var link = Prepared();
        var grant = Grant(1100);
        Check(!link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _)
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1000))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1400))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1100, valid: 1200))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1100, connection: Nonce(1001)))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1100, attempt: Nonce(90)))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1100, kx: Sign))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _, Grant(1100, wallExpiry: VerifyUnix + 100))
            && !link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out _,
                Grant(1100, wallExpiry: VerifyUnix + Link.MaximumRunMilliseconds + 1)),
            "BEGIN requires verified unexpired context for this attempt, peer and prepared keys");
        MatchRequest(link, Link.Kind.Begin, 6, 1200, 10, grant);
        Check(!link.TryReceive(Vector(11), Good(), 2400, out _), "BEGIN response after authorization deadline rejected");

        link = Ready(limit: 2);
        Check(!link.TryRequest(Link.Kind.Prepare, Nonce(3), Good(), 140, out _) && link.State == Link.Phase.Stopped,
            "nonce history exhausts before reuse");
        var hard = 1200 + Link.MaximumRunMilliseconds;
        link = Prepared();
        var fullExpiry = VerifyUnix + Link.MaximumRunMilliseconds;
        Check(link.TryRequest(Link.Kind.Begin, Nonce(6), Good(), 1200, out var fullBegin, Grant(1200, wallExpiry: fullExpiry))
            && Text(fullBegin) == Text(Vector(10)).Replace(FixtureHardExpiry.ToString(CultureInfo.InvariantCulture),
                fullExpiry.ToString(CultureInfo.InvariantCulture)), "full hard lifetime is projected from the same verified UTC expiry");
        Accept(link, 11, 1201);
        var nonce = 10;
        for (var now = 1201 + Link.PulseMilliseconds; now < hard; now += Link.PulseMilliseconds)
        {
            Check(link.TryRequest(Link.Kind.Check, Nonce(nonce), Good(), now, out _)
                && link.TryReceive(Encode(Link.Kind.Visible, nonce), Good(), now, out _), "full run fits bounded pulse history");
            nonce++;
        }
        Check(!link.Observe(Good(), hard), "successful visibility pulses never extend hard expiry");
    }

    private static Link Bind(int limit = Link.MaximumNonces, long expires = 20_100)
    {
        Check(Link.TryBind(Launch(expires), Good(), 112, out var link, limit), "trusted admission");
        return link;
    }

    private static Link Ready(int limit = Link.MaximumNonces)
    {
        var link = Bind(limit);
        MatchRequest(link, Link.Kind.Hello, 1, 120, 0);
        Accept(link, 1, 121);
        MatchRequest(link, Link.Kind.Check, 2, 130, 2);
        Accept(link, 3, 131);
        return link;
    }

    private static Link Preparing()
    {
        var link = Ready();
        MatchRequest(link, Link.Kind.Prepare, 3, 140, 4);
        Accept(link, 5, 141);
        return link;
    }

    private static Link Prepared()
    {
        var link = Preparing();
        MatchRequest(link, Link.Kind.Check, 5, 1000, 8);
        Accept(link, 9, 1001);
        return link;
    }

    private static Link.Launch Launch(long expires = 20_100, uint session = 7)
        => new Link.Launch(Attempt, 42, session, 100, expires);

    private static Link.Peer Good(string connection = null, uint process = 42, uint console = 7, long connected = 110,
        long authenticated = 111, bool trusted = true, bool onDemand = true, bool visible = true, bool stopVisible = true,
        uint session = 7)
        => new Link.Peer(connection ?? Nonce(1000), process, session, console, connected, authenticated, trusted, onDemand,
            visible, stopVisible);

    private static Link.BeginAuthorization Grant(long verified, long valid = 2400, long wallExpiry = FixtureHardExpiry, string connection = null,
        string attempt = Attempt, string kx = Kx)
        => new Link.BeginAuthorization(new Link.BeginData(attempt, "ICEiIyQlJicoKSorLC0uLw", "Pk0_LqNw-qu_ZyXib1-Xxf2M4SsTD1wvjttW0RjtfP8",
            "0uuZO2MUNSjnDc3H65yiEBDddpvpUlDCxbq_rRXUWOI", wallExpiry, "https://viewer.frontera.test", "wss://relay.frontera.test:8443",
            Control, Media), connection ?? Nonce(1000), kx, Sign, verified, VerifyUnix, valid);

    private static void MatchRequest(Link link, Link.Kind kind, int nonce, long now, int vector, Link.BeginAuthorization grant = null)
        => Check(link.TryRequest(kind, Nonce(nonce), Good(), now, out var wire, grant)
            && Text(wire) == Text(Vector(vector)), "request matches shared vector " + vector);

    private static void Accept(Link link, int vector, long now)
        => Check(link.TryReceive(Vector(vector), Good(), now, out var ack) && ack == null, "accepted shared response " + vector);

    private static byte[] Encode(Link.Kind kind, int nonce, string payload = null)
    {
        Check(Link.TryEncode(kind, Nonce(nonce), payload, out var wire), "fixture encoded");
        return wire;
    }

    private static string Nonce(int id) => id.ToString("x32", CultureInfo.InvariantCulture);
    private static string Text(byte[] wire) => Encoding.ASCII.GetString(wire);
    private static byte[] Bytes(string text) => Encoding.ASCII.GetBytes(text);
    private static byte[] Vector(int index) => Bytes(Vectors[index] + "\n");

    private static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
        _checked++;
    }
}
