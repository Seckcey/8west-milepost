using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using static Program;

internal sealed class BrokerHarness : IFronteraTunnelRunIo, IDisposable
{
    private const uint SyntheticProcess = 42;
    private const uint SyntheticSession = 7;
    private const long JoinBudget = 12_000;

    // Public keys from the repository's synthetic foreground vectors. No private key
    // or transport exists for this peer in this executable.
    private const string PeerKeys = "az7mdGNYPL49wI_p0HZcJmb_UhDdUnydhwXkSSfIDVU dPyio7OJ-xpk2b9SzA3UwpZPOATAz3x1XoUTxtuBmNw";

    private readonly FixtureClock _clock;
    private readonly PinnedPortal _portal;
    private readonly FronteraTunnelOffer _offer;
    private readonly FronteraTunnelRun _owner;
    private readonly Proof _proof;
    private Foreground.Peer _peer;
    private Dictionary<string, object> _launch, _bootstrap;
    private FronteraTunnelRunStagingDeadlines? _staging;
    private long _proveDispatch = -1;
    private int _drains;
    private bool _registered, _matchedRepoll, _proved;
    private string _prepare, _lease;
    internal string Fingerprint { get; }
    internal string Evidence { get; private set; }

    internal BrokerHarness(FixtureClock clock, PinnedPortal portal, FronteraTunnelOffer offer)
    {
        _clock = clock;
        _portal = portal;
        _offer = offer;
        Proof proof = null;
        _owner = new FronteraTunnelRun(offer, _clock.Read, () => _peer, Nonce, this, (wire, wall) =>
        {
            proof = new Proof(wire, wall);
            return new FronteraTunnelRunProofSigner(proof);
        });
        _proof = proof;
        Require(Proof.TryHex(_proof.PublicKey, 65, out var key), "CNG public point");
        Fingerprint = Proof.Hex(Proof.Hash(key));
    }

    private async Task<bool> StepAsync()
    {
        Task<bool> work;
        _clock.BeginDispatch();
        try { work = _owner.StepAsync(); }
        finally { _clock.EndDispatch(); }
        return await work;
    }

    internal async Task RegisterAsync()
    {
        Require(await StepAsync() && _lease != null && !_registered, "real owner obtains the Open lease before making itself available");
        Require(await StepAsync() && _registered, "real owner registered via initial poll");
    }

    internal async Task ExerciseAsync(CancellationToken cancellation)
    {
        var startup = Stopwatch.StartNew();
        while (!_staging.HasValue)
        {
            cancellation.ThrowIfCancellationRequested();
            Require(startup.ElapsedMilliseconds < 20_000 && _drains == 0 && !_owner.Retired, "broker attempt startup");
            if (!await StepAsync()) await Task.Delay(15, cancellation);
        }

        Evidence = "synthetic BEGUN";
        var staged = _staging.Value;
        var initial = ReadActive(staged.Bounds.Sequence);
        var joinUntil = _proveDispatch + JoinBudget;
        Require(staged.Bounds.JoinUntil == joinUntil && initial.JoinUntil == joinUntil
            && !_owner.ReadStagingDeadlines(staged.Attempt, _prepare, staged.BeginNonce).HasValue,
            "BEGUN consumes staging and preserves the prove deadline");

        // Use the real elapsed clock until the last millisecond. Sampling each
        // side explicitly avoids timer overshoot hiding an early or late cutoff.
        _clock.Limit(joinUntil - 1);
        while (_clock.RawElapsed < joinUntil - 1)
        {
            cancellation.ThrowIfCancellationRequested();
            if (!await StepAsync()) await Task.Delay(15, cancellation);
            initial = ReadActive(initial.Sequence);
        }
        var before = ReadActive(initial.Sequence);
        Require(before.ObservedAt == joinUntil - 1 && before.Until == joinUntil, "last millisecond of the exact join budget");

        while (_clock.RawElapsed < joinUntil)
            await Task.Delay(1, cancellation);
        _clock.Limit(joinUntil);
        Require(!_owner.ReadNativeDeadlines().HasValue && !_owner.CanUseMedia(_prepare, 0)
            && !_owner.CanUseMedia(_prepare, 1), "snapshot and media unavailable at the exact join deadline");
        _clock.Limit(long.MaxValue);

        Evidence = "exact prove deadline reached";
        Require(await StepAsync() && _drains == 1, "one confirmed synthetic drain");
        await StepAsync();
        Require(_drains == 1 && !_owner.StopReceipt && !_owner.StopDrained && !_owner.Retired,
            "local drain without authority signed Stop evidence");
        Evidence = null;
    }

    private FronteraTunnelRunDeadlines ReadActive(long previousSequence)
    {
        var snapshot = _owner.ReadNativeDeadlines();
        Require(snapshot.HasValue && snapshot.Value.Run == _prepare && snapshot.Value.Sequence > previousSequence
            && snapshot.Value.JoinUntil == _proveDispatch + JoinBudget
            && snapshot.Value.Until > snapshot.Value.ObservedAt && !_owner.CanUseMedia(_prepare, 0)
            && !_owner.CanUseMedia(_prepare, 1), "ordered active snapshot grants no media");
        return snapshot.Value;
    }

    public async Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
    {
        Evidence = "received the real broker launch";
        var dispatched = _clock.Dispatch;
        Require(dispatched >= 0 && Equals(_launch?["attempt"], attempt), "real launch identity and dispatch");
        await Task.Delay(1, cancellation);
        var connected = _clock.Read().Elapsed;
        Require(connected > dispatched && connected < presentBy && presentBy <= launchUntil, "bounded synthetic peer presentation");
        _peer = new Foreground.Peer(Nonce(), SyntheticProcess, SyntheticSession, SyntheticSession,
            connected, connected, trusted: true, onDemand: true, visible: true, stopVisible: true);
        return new Foreground.Launch(attempt, SyntheticProcess, SyntheticSession, dispatched, launchUntil);
    }

    public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        Require(Foreground.TryDecode(request, out var frame), "canonical foreground request");
        var reply = Foreground.Kind.Visible;
        string payload = null;
        switch (frame.Type)
        {
            case Foreground.Kind.Hello:
                reply = Foreground.Kind.HelloAck;
                break;
            case Foreground.Kind.Check:
                if (_prepare != null && !_staging.HasValue)
                {
                    reply = Foreground.Kind.Prepared;
                    payload = PeerKeys;
                }
                break;
            case Foreground.Kind.Prepare:
                Require(_prepare == null, "single PREPARE");
                _prepare = frame.Nonce;
                reply = Foreground.Kind.PrepareAck;
                break;
            case Foreground.Kind.Begin:
                RecordBegin(frame);
                reply = Foreground.Kind.Begun;
                break;
            default:
                throw new InvalidOperationException("unexpected synthetic foreground work");
        }
        Require(Foreground.TryEncode(reply, frame.Nonce, payload, out var response), "canonical foreground reply");
        return Task.FromResult(response);
    }

    private void RecordBegin(Foreground.Frame frame)
    {
        Evidence = "received BEGIN with a real PHP host bootstrap";
        var attempt = (string)_launch["attempt"];
        Require(_bootstrap != null && !_staging.HasValue && frame.Fields[1] == attempt
            && frame.Fields[2] == (string)_bootstrap["sid"] && frame.Fields[3] == (string)_bootstrap["binding"]
            && frame.Fields[4] == (string)_bootstrap["authorityPublicKey"] && frame.Fields[6] == _offer.Origin
            && frame.Fields[7] == (string)_bootstrap["socketTarget"], "BEGIN carries the validated host bootstrap");

        var stage = _owner.ReadStagingDeadlines(attempt, _prepare, frame.Nonce);
        Require(stage.HasValue && stage.Value.Attempt == attempt && stage.Value.BeginNonce == frame.Nonce
            && stage.Value.Bounds.Run == _prepare && stage.Value.Bounds.JoinUntil == _proveDispatch + JoinBudget
            && stage.Value.Until > stage.Value.Bounds.ObservedAt && stage.Value.Until <= stage.Value.Bounds.VisibleUntil
            && !_owner.ReadStagingDeadlines(attempt, frame.Nonce, _prepare).HasValue
            && !_owner.ReadNativeDeadlines().HasValue && !_owner.CanUseMedia(_prepare, 0), "bounded staging precedes BEGUN");
        _staging = stage;
    }

    public async Task<byte[]> BrokerAsync(FronteraTunnelOperation operation, byte[] request, CancellationToken cancellation)
    {
        Require(FronteraTunnelWire.TryDecode(request, out var fields) && Equals(fields["public_key"], _proof.PublicKey)
            && Equals(fields["generation"], _offer.Generation), "owner keeps its exact enrollment and CNG key");
        if (operation == FronteraTunnelOperation.Prove)
        {
            Require(_matchedRepoll && !_proved && _proveDispatch < 0 && _clock.Dispatch >= 0, "matching re-poll before one prove");
            _proveDispatch = _clock.Dispatch;
            Evidence = "dispatched the CNG launch proof";
        }
        var bytes = await _portal.DeviceAsync(_offer, request, cancellation);
        Require(FronteraTunnelWire.TryReadResponse(operation, bytes, out var response), "real broker reply fits operation");
        switch (operation)
        {
            case FronteraTunnelOperation.RegistrationOpen:
                Require(_lease == null && Equals(response["binding"], Fingerprint) && Equals(response["nonce"], fields["nonce"])
                    && Equals(response["generation"], _offer.Generation), "Go issued a lease for the exact CNG key, nonce and enrollment");
                _lease = (string)response["lease"];
                break;
            case FronteraTunnelOperation.Poll:
                Require(_lease != null && Equals(fields["lease"], _lease), "all polls carry the real broker-issued lease");
                RecordPoll(response);
                break;
            case FronteraTunnelOperation.Prove:
                Require(Equals(response["state"], "register_required"), "Go accepted the Windows CNG proof");
                _proved = true;
                break;
            case FronteraTunnelOperation.RegisterHost:
                Require(_proved && _bootstrap == null && Equals(response["state"], "connected")
                    && response["bootstrap"] is Dictionary<string, object>, "Go accepted the signed Windows registration");
                _bootstrap = (Dictionary<string, object>)response["bootstrap"];
                break;
            default:
                throw new InvalidOperationException("unexpected operation in the unjoined synthetic attempt");
        }
        return bytes;
    }

    private void RecordPoll(Dictionary<string, object> response)
    {
        var state = response["state"] as string;
        if (!_registered)
        {
            Require(state == "registered", "initial poll must register the CNG key");
            _registered = true;
        }
        else if (_launch == null)
        {
            Require(state == "launch", "real staff Connect must request a launch");
            _launch = response;
        }
        else if (!_matchedRepoll)
        {
            Require(state == "launch" && _prepare != null
                && Equals(response["attempt"], _launch["attempt"]) && Equals(response["challenge"], _launch["challenge"])
                && Equals(response["role"], _launch["role"]) && Equals(response["user_id"], _launch["user_id"]),
                "real post-PREPARE poll must match the original launch");
            _matchedRepoll = true;
        }
    }

    public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation)
        => throw new InvalidOperationException("the fixture receives no foreground Stop");

    public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        Require(Equals(_launch?["attempt"], attempt) && until > _clock.Read().Elapsed && _staging.HasValue, "bounded synthetic drain");
        _drains++;
        return Task.FromResult(new FronteraTunnelRunDrain(true, true, true));
    }

    private static string Nonce()
    {
        var bytes = new byte[16];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
        return Proof.Hex(bytes);
    }

    public void Dispose() => _proof.Dispose();
}
