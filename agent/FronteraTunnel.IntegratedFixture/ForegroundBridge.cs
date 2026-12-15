using System;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using static FixtureProtocol;

internal sealed class ForegroundBridge : IDisposable
{
    private readonly string _image;
    private readonly FixtureSetup _setup;
    private readonly object _sync = new object();
    private readonly TaskCompletionSource<Foreground.Launch> _presented = NewResult<Foreground.Launch>();
    private readonly TaskCompletionSource<bool> _drained = NewResult<bool>();
    private readonly PreparedEvidence _prepared = new PreparedEvidence();
    private IsolatedChild _child;
    private FixtureLines _lines;
    private Request _pending;
    private PeerBox _peer;
    private long _dispatchLimit, _presentBy;
    private string _connection;
    private volatile bool _revoked;
    internal string Attempt { get; private set; }
    internal bool Ended => _lines?.Ended == true;
    internal bool Broken => _lines?.Broken == true;
    internal bool DrainObserved { get; private set; }
    internal bool PositiveDrain { get; private set; }
    internal bool Closed { get; private set; }
    internal bool QueueSettled { get; private set; }
    internal bool PrepareAcknowledged { get; private set; }
    internal (string Kx, string Sign) PreparedKeys
    {
        get { lock (_sync) return _prepared.Keys; }
    }

    private sealed class PeerBox
    {
        internal readonly Foreground.Peer Value;
        internal PeerBox(Foreground.Peer value) { Value = value; }
    }

    private sealed class Request
    {
        internal readonly Foreground.Frame Frame;
        internal readonly TaskCompletionSource<byte[]> Reply = NewResult<byte[]>();
        internal Request(Foreground.Frame frame) { Frame = frame; }
    }

    internal ForegroundBridge(string image, FixtureSetup setup) { _image = image; _setup = setup; }
    private static TaskCompletionSource<T> NewResult<T>() =>
        new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);

    internal Foreground.Peer ReadPeer() => Volatile.Read(ref _peer)?.Value ?? default;

    internal async Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken token)
    {
        Require(_child == null && IsNonce(attempt));
        token.ThrowIfCancellationRequested();
        Attempt = attempt;
        _connection = Nonce();
        _dispatchLimit = launchUntil;
        _presentBy = presentBy;
        _child = new IsolatedChild(_image);
        Require(_child.DispatchedAt < presentBy && presentBy <= launchUntil);
        var lines = new FixtureLines(_child.FromChild, _child.ToChild, ChildLimit);
        Volatile.Write(ref _lines, lines);
        using (token.Register(() => _presented.TrySetCanceled()))
        {
            var setup = Line("FTP3", "LAUNCH", attempt, _child.Process, _child.Session, _connection, _child.Desktop,
                _child.DispatchedAt, presentBy, launchUntil, _setup.ViewerPort, _setup.HostPort, _setup.Spki);
            await Within(lines.SendOrdinary(setup), checked((int)(presentBy - PipeClock.Read().Elapsed)), token);
            return await _presented.Task;
        }
    }

    internal void Hello(string[] fields)
    {
        Require(fields.Length == 8 && fields[2] == Attempt
            && Number(fields[3]) == _child.Process && Number(fields[4]) == _child.Session && fields[5] == _connection);
        var connected = Number(fields[6]);
        var authenticated = Number(fields[7]);
        var now = PipeClock.Read().Elapsed;
        Require(connected > _child.DispatchedAt && authenticated >= connected && authenticated <= now && now < _presentBy);
        var peer = new Foreground.Peer(_connection, _child.Process, _child.Session, _child.Session, connected, authenticated,
            trusted: true, onDemand: true, visible: true, stopVisible: true);
        Volatile.Write(ref _peer, new PeerBox(peer));
        Require(_presented.TrySetResult(new Foreground.Launch(Attempt, _child.Process, _child.Session, _child.DispatchedAt, _dispatchLimit)));
    }

    internal bool TryRead(out string line)
    {
        line = null;
        return _lines?.TryRead(out line) == true;
    }

    internal async Task<byte[]> ExchangeAsync(Foreground.Frame frame, string wire, string stage, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var pending = new Request(frame);
        lock (_sync)
        {
            Require(_pending == null && !_revoked);
            _pending = pending;
        }
        try
        {
            using (token.Register(() => pending.Reply.TrySetCanceled()))
            {
                await Within(stage == null ? _lines.SendOrdinary(wire) : _lines.SendOrdinary(stage, wire),
                    Foreground.VisibilityMilliseconds, token);
                return await pending.Reply.Task;
            }
        }
        finally
        {
            lock (_sync)
            {
                if (_pending == pending) _pending = null;
            }
        }
    }

    internal bool Reply(Foreground.Frame frame, byte[] wire)
    {
        lock (_sync)
        {
            if (_revoked) return false;
            Require(_pending != null && _pending.Frame.Nonce == frame.Nonce && Matches(_pending.Frame.Type, frame.Type));
            var firstPrepared = frame.Type == Foreground.Kind.Prepared && _prepared.Observe(_pending.Frame, frame);
            if (frame.Type == Foreground.Kind.PrepareAck) PrepareAcknowledged = true;
            Require(_pending.Reply.TrySetResult(wire));
            return firstPrepared;
        }
    }

    private static bool Matches(Foreground.Kind command, Foreground.Kind response)
    {
        switch (command)
        {
            case Foreground.Kind.Hello: return response == Foreground.Kind.HelloAck;
            case Foreground.Kind.Prepare: return response == Foreground.Kind.PrepareAck;
            case Foreground.Kind.Check:
                return response == Foreground.Kind.Visible || response == Foreground.Kind.Pending || response == Foreground.Kind.Prepared;
            case Foreground.Kind.Begin: return response == Foreground.Kind.Begun;
            default: return false;
        }
    }

    internal Task SendOrdinary(string line) => _lines.SendOrdinary(line);
    internal Task SendCleanup(string line) => _lines.Send(line);

    internal void Revoke()
    {
        _revoked = true;
        _lines?.RevokeOrdinary();
        _presented.TrySetCanceled();
        lock (_sync) _pending?.Reply.TrySetCanceled();
    }

    internal void Drained(string evidence)
    {
        Require(!DrainObserved && (evidence == "0" || evidence == "1"));
        DrainObserved = true;
        PositiveDrain = evidence == "1";
        _drained.TrySetResult(PositiveDrain);
    }

    internal void BrowserClosed()
    {
        Require(DrainObserved && !Closed);
        Closed = true;
    }

    internal async Task<FronteraTunnelRunDrain> WaitForDrainAsync(CancellationToken token)
    {
        var canceled = NewResult<bool>();
        using (token.Register(() => canceled.TrySetResult(false)))
        {
            var result = await Task.WhenAny(_drained.Task, canceled.Task);
            var confirmed = result == _drained.Task && await _drained.Task && !token.IsCancellationRequested;
            return new FronteraTunnelRunDrain(confirmed, confirmed, confirmed);
        }
    }

    internal async Task CheckExitAsync(CancellationToken cancellation)
    {
        Require(Closed);
        await _lines.CloseCleanlyAsync(cancellation);
        lock (_sync) Require(_pending == null);
        Require(_child.WaitForExit() == 0);
        QueueSettled = true;
    }

    internal async Task ObserveFailedExitAsync()
    {
        var lines = Volatile.Read(ref _lines);
        // After failing, only relieve pipe backpressure and let the child clean up its own browser.
        if (lines != null && await lines.DiscardUntilEndedAsync(8000)) _child.WaitForExit();
    }

    public void Dispose()
    {
        Revoke();
        try { _child?.Dispose(); }
        finally { _lines?.Dispose(); }
    }
}

internal sealed class PreparedEvidence
{
    private string _lastCheck;
    internal (string Kx, string Sign) Keys { get; private set; }

    internal bool Observe(Foreground.Frame check, Foreground.Frame reply)
    {
        Require(check.Type == Foreground.Kind.Check && reply.Type == Foreground.Kind.Prepared && check.Nonce == reply.Nonce
            && check.Nonce != _lastCheck && reply.Fields?.Length == 2 && FronteraTunnelWire.Distinct32(reply.Fields[0], reply.Fields[1]));
        var first = _lastCheck == null;
        if (first) Keys = (reply.Fields[0], reply.Fields[1]);
        else Require(Keys.Kx == reply.Fields[0] && Keys.Sign == reply.Fields[1]);
        _lastCheck = check.Nonce;
        return first;
    }
}

internal sealed class StopHandshake
{
    private Task _hostWrite;
    private string _buttonNonce, _accepted;
    private bool _acceptedAfterHostRequest, _acknowledged;
    internal bool Seen { get; private set; }
    internal bool HostRequested => _hostWrite != null;
    internal bool HostQualified => _hostWrite?.Status == TaskStatus.RanToCompletion
        && _acceptedAfterHostRequest && _acknowledged;

    internal void RequestHost(string attempt, string run, string buttonNonce, Func<string, Task> write)
    {
        Require(!HostRequested && !Seen && IsNonce(attempt) && IsNonce(run) && IsNonce(buttonNonce)
            && attempt != run && buttonNonce != attempt && buttonNonce != run);
        _buttonNonce = buttonNonce;
        _hostWrite = write(Line("FTP3", "HOST_STOP", attempt, run, buttonNonce));
    }

    internal void Observe(string nonce, bool accepted, bool alreadyRevoked)
    {
        Require(!Seen && IsNonce(nonce));
        Seen = true;
        if (accepted)
        {
            _accepted = nonce;
            _acceptedAfterHostRequest = HostRequested && nonce == _buttonNonce && !alreadyRevoked;
        }
    }

    internal void CheckAck(string nonce) => Require(_accepted != null && _accepted == nonce && !_acknowledged);
    internal void AckWritten(string nonce)
    {
        CheckAck(nonce);
        _acknowledged = true;
    }
}
