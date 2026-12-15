using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;

internal static class Program
{
    private const string Attempt = "101112131415161718191a1b1c1d1e1f";
    private const string Viewer = "https://127.0.0.1:43081";
    private const string HostSocket = "wss://127.0.0.1:43082";
    private const string Session = "ICEiIyQlJicoKSorLC0uLw";
    private const string Binding = "Pk0_LqNw-qu_ZyXib1-Xxf2M4SsTD1wvjttW0RjtfP8";
    private const string Authority = "0uuZO2MUNSjnDc3H65yiEBDddpvpUlDCxbq_rRXUWOI";
    private const string Control = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    private const string Media = "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE";
    private const string PeerKx = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU";
    private const string PeerSign = "dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";
    private const uint WrongPid = 72;
    private const uint StaleSnapshot = 73;
    private const uint DrainedEof = 74;
    private const uint Deadline = 75;
    private const uint Malformed = 76;

    internal static int Main(string[] args)
    {
        if (args.Length < 1 || args.Length > 2) return 2;
        var mode = args.Length == 1 ? "--ordered" : args[1];
        var modes = new[] { "--ordered", "--wrong-peer", "--stale-stage", "--pipe-eof", "--missing-begin", "--partial-eof" };
        if (Array.IndexOf(modes, mode) < 0) return 2;
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        try
        {
            var image = Path.GetFullPath(args[0]);
            Require(Path.GetFileName(image).Equals("FronteraTunnelPipeChild.exe", StringComparison.OrdinalIgnoreCase)
                && File.Exists(image) && (File.GetAttributes(image) & FileAttributes.ReparsePoint) == 0);
            using (var child = new IsolatedChild(image))
            {
                var work = Task.Run(() => Exercise(child, mode));
                if (!work.Wait(TimeSpan.FromSeconds(10))) throw new InvalidOperationException("fixture watchdog");
                work.GetAwaiter().GetResult();
            }
            Console.WriteLine("PASS private Windows foreground pipe " + mode);
            return 0;
        }
        catch (Exception error)
        {
            if (error is AggregateException nested) error = nested.GetBaseException();
            Console.Error.WriteLine(error is UnexpectedExit ? error.Message
                : error.Message == "fixture watchdog" ? "FAIL private Windows pipe watchdog"
                : "FAIL private Windows foreground pipe assertion or cleanup");
            return 1;
        }
    }

    private static void Exercise(IsolatedChild child, string mode)
    {
        var pipe = new Frames(child.FromChild, child.ToChild);
        var connection = Guid.NewGuid().ToString("N");
        var launchEnd = checked(child.DispatchedAt + Foreground.StartupMilliseconds);
        var pid = mode == "--wrong-peer" ? checked(child.Process + 1) : child.Process;
        pipe.Send("FTP2", "LAUNCH", Attempt, pid, child.Session, connection, child.Desktop, child.DispatchedAt, launchEnd);
        if (mode == "--wrong-peer")
        {
            CheckExit(child, pipe, WrongPid);
            return;
        }

        var ready = pipe.Receive()?.Split(' ');
        Require(ready?.Length == 8 && ready[0] == "FTP2" && ready[1] == "ALIVE" && ready[2] == Attempt
            && Number(ready[3]) == child.Process && Number(ready[4]) == child.Session && ready[5] == connection);
        var connected = Number(ready[6]);
        var authenticated = Number(ready[7]);
        var now = PipeClock.Read();
        Require(connected > child.DispatchedAt && authenticated >= connected && authenticated <= now.Elapsed);
        var peer = new Foreground.Peer(connection, child.Process, child.Session, child.Session,
            connected, authenticated, trusted: true, onDemand: true, visible: true, stopVisible: true);
        var launch = new Foreground.Launch(Attempt, child.Process, child.Session, child.DispatchedAt, launchEnd);
        Require(Foreground.TryBind(launch, peer, now.Elapsed, out var link));

        SendForeground(Foreground.Kind.Hello, Foreground.Kind.HelloAck, pipe, link, peer, 1);
        SendForeground(Foreground.Kind.Check, Foreground.Kind.Visible, pipe, link, peer, 2);
        var prepare = SendForeground(Foreground.Kind.Prepare, Foreground.Kind.PrepareAck, pipe, link, peer, 3);
        var lastCheck = PipeClock.Read().Elapsed;
        SendForeground(Foreground.Kind.Check, Foreground.Kind.Prepared, pipe, link, peer, 4);
        Require(link.Kx == PeerKx && link.Sign == PeerSign);

        // The inert stage explicitly simulates broker authorization. Neither endpoint
        // loads a browser or creates a transport grant here.
        var provedAt = PipeClock.Read().Elapsed;
        var staged = PipeClock.Read();
        var visible = checked(lastCheck + Foreground.VisibilityMilliseconds);
        var native = checked(provedAt + 30_000);
        var poll = checked(provedAt + 45_000);
        var offer = checked(provedAt + 90_000);
        var hard = checked(provedAt + 30_000);
        var join = checked(provedAt + 12_000);
        var beginUntil = Math.Min(visible, launchEnd);
        var beginNonce = Nonce(5);
        var begin = new Foreground.BeginData(Attempt, Session, Binding, Authority,
            checked(staged.Unix + hard - staged.Elapsed), Viewer, HostSocket, Control, Media);
        var authorization = new Foreground.BeginAuthorization(begin, peer.Connection, link.Kx, link.Sign,
            staged.Elapsed, staged.Unix, beginUntil);
        Require(link.TryRequest(Foreground.Kind.Begin, beginNonce, peer, staged.Elapsed, out var wire, authorization));
        pipe.Send("FTP2", "STAGE", Attempt, prepare, beginNonce, 1, staged.Elapsed,
            mode == "--stale-stage" ? staged.Unix - 5000 : staged.Unix, native, poll, offer, hard, visible, join, beginUntil);
        if (mode == "--stale-stage" || mode == "--missing-begin")
        {
            link.Close();
            CheckExit(child, pipe, mode == "--stale-stage" ? StaleSnapshot : Deadline);
            return;
        }
        pipe.Write(wire);
        Accept(pipe, link, peer, Foreground.Kind.Begun, beginNonce);

        var active = PipeClock.Read();
        pipe.Send("FTP2", "ACTIVE", Attempt, prepare, beginNonce, 2, active.Elapsed, active.Unix,
            native, poll, offer, hard, visible, join, 0);
        Require(pipe.Receive() == "FTP2 NO_MEDIA " + Attempt + " " + prepare + " 2\n");
        link.Close();
        Require(link.State == Foreground.Phase.Stopped);
        if (mode == "--pipe-eof" || mode == "--partial-eof")
        {
            if (mode == "--partial-eof") pipe.SendPartialRevoke();
            child.ToChild.Dispose();
            CheckExit(child, pipe, mode == "--pipe-eof" ? DrainedEof : Malformed);
            return;
        }
        pipe.Send("FTP2", "REVOKE", Attempt, prepare);
        Require(pipe.Receive() == "FTP2 DRAINED " + Attempt + " " + prepare + " UNSIGNED\n");
        CheckExit(child, pipe, 0);
    }

    private static void CheckExit(IsolatedChild child, Frames pipe, uint expected)
    {
        Require(pipe.Receive() == null);
        var actual = child.WaitForExit();
        if (actual != expected) throw new UnexpectedExit(actual, expected);
    }

    private sealed class UnexpectedExit : Exception
    {
        internal UnexpectedExit(uint actual, uint expected)
            : base($"FAIL isolated child returned {actual}, expected {expected}") { }
    }

    private static string SendForeground(Foreground.Kind kind, Foreground.Kind expected, Frames pipe,
        Foreground link, Foreground.Peer peer, int sequence)
    {
        var nonce = Nonce(sequence);
        Require(link.TryRequest(kind, nonce, peer, PipeClock.Read().Elapsed, out var wire));
        pipe.Write(wire);
        Accept(pipe, link, peer, expected, nonce);
        return nonce;
    }

    private static void Accept(Frames pipe, Foreground link, Foreground.Peer peer, Foreground.Kind kind, string nonce)
    {
        var response = pipe.Receive();
        var wire = response == null ? null : Encoding.ASCII.GetBytes(response);
        Require(Foreground.TryDecode(wire, out var frame) && frame.Type == kind && frame.Nonce == nonce
            && link.TryReceive(wire, peer, PipeClock.Read().Elapsed, out var stopAck) && stopAck == null);
    }

    private static string Nonce(int value) => value.ToString("x32", CultureInfo.InvariantCulture);

    private static long Number(string value)
    {
        if (!long.TryParse(value.TrimEnd('\n'), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || number <= 0 || number.ToString(CultureInfo.InvariantCulture) != value.TrimEnd('\n'))
            throw new InvalidDataException("canonical fixture number");
        return number;
    }

    private static void Require(bool ok)
    {
        if (!ok) throw new InvalidDataException("fixture assertion");
    }

    private sealed class Frames
    {
        private readonly Stream _read, _write;
        private readonly byte[] _buffer = new byte[Foreground.MaximumFrame];
        private int _sent, _received;

        internal Frames(Stream read, Stream write) { _read = read; _write = write; }

        internal void Send(params object[] fields) => Write(Encoding.ASCII.GetBytes(string.Join(" ", fields) + "\n"));

        internal void Write(byte[] bytes)
        {
            Require(++_sent <= 16 && bytes.Length > 0 && bytes.Length <= _buffer.Length && bytes[bytes.Length - 1] == 10);
            _write.Write(bytes, 0, bytes.Length);
            _write.Flush();
        }

        internal void SendPartialRevoke()
        {
            var partial = Encoding.ASCII.GetBytes("FTP2 RE");
            _write.Write(partial, 0, partial.Length);
            _write.Flush();
        }

        internal string Receive()
        {
            Require(++_received <= 16);
            for (int i = 0; i < _buffer.Length; i++)
            {
                var value = _read.ReadByte();
                if (value < 0 && i == 0) return null;
                Require(value == 10 || (value >= 32 && value <= 126));
                _buffer[i] = (byte)value;
                if (value == 10) return Encoding.ASCII.GetString(_buffer, 0, i + 1);
            }
            throw new InvalidDataException("fixture frame exceeds its bound");
        }
    }
}
