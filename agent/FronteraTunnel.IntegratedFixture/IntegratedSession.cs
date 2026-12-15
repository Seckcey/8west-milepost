using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Frontera.StopProof;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using Proof = EightWest.Agent.FronteraTunnelProof;
using static FixtureProtocol;

internal sealed class IntegratedSession : IFronteraTunnelRunIo, IDisposable
{
    private const string FaultLatchStage = "observe the child fault latch before drain";
    private const string FaultCloseStage = "observe child close after fault checks";
    private readonly FixtureLines _node;
    private readonly ForegroundBridge _child;
    private readonly PinnedPortal _portal;
    private readonly FixtureSetup _setup;
    private readonly string _bearer, _verifier;
    private readonly FronteraTunnelOffer _offer;
    private readonly FronteraTunnelRun _owner;
    private readonly Proof _proof;
    private readonly StopEvidence _evidence = new StopEvidence();
    private readonly StopHandshake _stop = new StopHandshake();
    private readonly FaultHandshake _fault;
    private readonly TransportExpiryFault _expiry;
    private readonly CancellationTokenSource _heartbeatStop = new CancellationTokenSource();
    private readonly List<Task<bool>> _steps = new List<Task<bool>>(6);
    private string _prepare;
    private StageInfo _stage;
    private FronteraTunnelRunDeadlines? _last;
    private FronteraTunnelRunTransportDeadlines? _lastTransport;
    private Grant? _pendingGrant;
    private long _sequence, _lastReceivedGrant, _activatedAt, _stopAt, _heartbeatAt, _lastWireUntil;
    private int _renewals;
    private bool _initiallyRegistered, _paintRequested, _painted, _input, _sustained, _stopping;
    private string _registrationLease;
    private bool _revokeSent, _drainDispatched;
    private Task<FronteraTunnelOffer> _heartbeat;
    private volatile string _failureStage = "register the CNG signer";

    private sealed class StageInfo
    {
        internal readonly string Begin, Run;
        internal readonly long JoinUntil, HardUntil, StagedUntil;
        internal StageInfo(string begin, string run, long join, long hard, long stagedUntil)
        { Begin = begin; Run = run; JoinUntil = join; HardUntil = hard; StagedUntil = stagedUntil; }
    }

    private readonly struct Grant
    {
        internal readonly long Sequence, Elapsed, Until, Ttl;
        internal readonly bool AfterFault;
        internal Grant(string[] fields, bool afterFault)
        {
            Require(fields.Length == 8);
            Sequence = Number(fields[4]);
            Elapsed = Number(fields[5], zero: true);
            Until = Number(fields[6]);
            Ttl = Number(fields[7]);
            Require(Ttl <= 3000);
            AfterFault = afterFault;
        }
    }

    internal IntegratedSession(FixtureLines node, FixtureSetup setup, PinnedPortal portal, string bearer,
        FronteraTunnelOffer offer, string image, string verifier)
    {
        _node = node;
        _setup = setup;
        _portal = portal;
        _bearer = bearer;
        _offer = offer;
        _verifier = verifier;
        if (setup.IsFault) _fault = new FaultHandshake(setup.Mode);
        if (setup.Mode == "expiry") _expiry = new TransportExpiryFault(stage => _failureStage = stage);
        _child = new ForegroundBridge(image, setup);
        Proof proof = null;
        _owner = new FronteraTunnelRun(offer, PipeClock.Read, _child.ReadPeer, Nonce, this, (wire, wall) =>
        {
            proof = new Proof(wire, wall);
            return new FronteraTunnelRunProofSigner(proof);
        });
        _proof = proof;
    }

    internal async Task RunAsync(CancellationToken cancellation)
    {
        try
        {
            Require(await _owner.StepAsync() && _registrationLease != null && !_initiallyRegistered);
            Require(await _owner.StepAsync() && _initiallyRegistered);
            Require(Proof.TryHex(_proof.PublicKey, 65, out var key));
            _failureStage = "wait for the real staff attempt";
            await Within(_node.Send(Line("registered", Proof.Hex(Proof.Hash(key)))), 2500, cancellation);
            Require(await _node.WaitAsync(20_000, cancellation) == "connected");
            _heartbeatAt = checked(PipeClock.Read().Elapsed + 35_000);

            while (true)
            {
                cancellation.ThrowIfCancellationRequested();
                Require(!_node.Broken && !_node.Ended && !_child.Broken);
                PumpChild();
                PumpNode();

                var now = PipeClock.Read().Elapsed;
                _steps.RemoveAll(step =>
                {
                    if (!step.IsCompleted) return false;
                    step.GetAwaiter().GetResult();
                    return true;
                });

                if (_stopping)
                {
                    _evidence.Step(_owner, _setup, locallyRevoked: true, cancellation);
                    Require(_evidence.Armed && now < _stopAt + 9500);
                    if (_heartbeat?.IsFaulted == true) _ = _heartbeat.Exception;
                    if (_child.Closed && _drainDispatched && _steps.Count == 0
                        && (_heartbeat == null || _heartbeat.IsCompleted) && _evidence.Settled(_setup, now))
                    {
                        await FinishAsync(cancellation);
                        return;
                    }
                }
                else
                {
                    MaintainOffer(now);
                    PublishActive(now);
                    _evidence.Step(_owner, _setup, locallyRevoked: false, cancellation);
                }

                if (_steps.Count < 6) _steps.Add(_owner.StepAsync());
                await Task.Delay(8, cancellation);
            }
        }
        catch
        {
            Console.Error.WriteLine("FAIL Windows integrated fixture could not " + _failureStage);
            try { Revoke(fromChild: false); }
            catch (Exception) { }
            try { await _child.ObserveFailedExitAsync(); }
            catch (Exception) { }
            throw;
        }
    }

    private void PumpChild()
    {
        for (int i = 0; i < 16 && _child.TryRead(out var line); i++)
        {
            Require(!_child.Closed);
            if (line.StartsWith("FRONTERA-TUNNEL-2 ", StringComparison.Ordinal))
            {
                var wire = Encoding.ASCII.GetBytes(line + "\n");
                Require(Foreground.TryDecode(wire, out var foreground));
                if (foreground.Type == Foreground.Kind.Stop)
                {
                    Require(!_stop.Seen && _prepare != null && !_child.Closed);
                    if (_expiry != null) _failureStage = TransportExpiryFault.DisabledAtCutoffStage;
                    var crossedExpiry = _expiry == null || ObserveTransportExpiry(PipeClock.Read());
                    var wasStopping = _stopping;
                    var accepted = _owner.ReceiveStop(wire);
                    _stop.Observe(foreground.Nonce, accepted, wasStopping);
                    Revoke(fromChild: true);
                    Require((_fault == null || _fault.Dispatched) && crossedExpiry
                        && (accepted || wasStopping || _expiry?.Expired == true));
                    if (_fault != null) Require(!_owner.CanUseMedia(_prepare, _sequence));
                    if (_expiry != null) _failureStage = _fault.Revoked ? "verify independent Stop and cleanup" : FaultLatchStage;
                }
                else if (_child.Reply(foreground, wire))
                {
                    _failureStage = "prove and register the prepared peer";
                }
                continue;
            }
            var fields = Fields(line);
            Require(fields.Length >= 2 && fields[0] == "FTP3");
            if (fields[1] == "ALIVE")
            {
                Require(!_stopping);
                _child.Hello(fields);
                continue;
            }
            var stage = Volatile.Read(ref _stage);
            var run = stage?.Run ?? (_child.PrepareAcknowledged ? _prepare : null);
            Require(fields.Length >= 4 && run != null && fields[2] == _child.Attempt && fields[3] == run);
            switch (fields[1])
            {
                case "GRANT":
                    if (!_stopping) _failureStage = "read the time bounded transport grant";
                    var grant = new Grant(fields, _fault?.Dispatched == true);
                    if (_stopping) break;
                    Require(stage != null && !_pendingGrant.HasValue && grant.Sequence == _lastReceivedGrant + 1);
                    _lastReceivedGrant = grant.Sequence;
                    if (_expiry?.Committed != true) _pendingGrant = grant;
                    else _failureStage = FaultLatchStage;
                    break;
                case "PAINTED":
                    Require(fields.Length == 4 && stage != null && !_stopping && _paintRequested && !_painted);
                    _painted = true;
                    _ = _node.Send(Line("painted", stage.Run));
                    break;
                case "INPUT":
                    Require(fields.Length == 4 && stage != null && !_stopping && _painted && !_input);
                    _input = true;
                    _ = _node.Send(Line("input", stage.Run));
                    break;
                case "DRAINED":
                    if (_expiry != null && !_fault.Revoked) _failureStage = FaultLatchStage;
                    Require(fields.Length == 5 && !_child.Closed && (_fault == null || _fault.Revoked));
                    Revoke(fromChild: true);
                    _child.Drained(fields[4]);
                    break;
                case "REVOKED":
                    _failureStage = "validate immediate fault revocation";
                    Require(_fault != null && stage != null);
                    var observed = PipeClock.Read();
                    var cause = _fault.ObserveRevoked(fields, observed.Elapsed);
                    if (_expiry != null)
                    {
                        _failureStage = TransportExpiryFault.DisabledAtCutoffStage;
                        Require(ObserveTransportExpiry(observed));
                        _expiry.CheckCause(cause, observed);
                    }
                    Revoke(fromChild: true);
                    Require(!_owner.CanUseMedia(stage.Run, _sequence));
                    _ = _node.Send(Line("revoked", stage.Run, _setup.Mode));
                    _failureStage = "verify independent Stop and cleanup";
                    break;
                case "CHECKED":
                    if (_expiry != null) _failureStage = FaultCloseStage;
                    Require(_fault != null && _stopping);
                    _fault.ObserveChecked(fields);
                    break;
                case "CLOSED":
                    if (_expiry != null) _failureStage = FaultCloseStage;
                    Require(fields.Length == 4 && _stopping && (_fault == null || _fault.Checked));
                    _child.BrowserClosed();
                    break;
                default:
                    Require(false);
                    break;
            }
        }
        Require(!_child.Ended || _child.Closed);
    }

    private void PumpNode()
    {
        for (int i = 0; i < 16 && _node.TryRead(out var line); i++)
        {
            var fields = Fields(line);
            var stage = Volatile.Read(ref _stage);
            Require(fields.Length >= 2 && stage != null && fields[1] == stage.Run);
            switch (fields[0])
            {
                case "manifest": case "stop": case "ended":
                    Require(fields.Length == 3);
                    _evidence.Add(fields[0], fields[2], _setup.Mode);
                    break;
                case "paint":
                    Require(fields.Length == 2 && !_paintRequested && !_stopping && _sequence > 0);
                    _paintRequested = true;
                    _ = _child.SendOrdinary(Line("FTP3", "PAINT", _child.Attempt, stage.Run));
                    break;
                case "arm":
                    Require(fields.Length == 2 && _input && !_stopping && (!_setup.NeedsSustained || _sustained));
                    _evidence.Arm(_verifier);
                    _failureStage = "verify independent Stop and cleanup";
                    _ = _node.Send(Line("armed", stage.Run));
                    break;
                case "host_stop":
                    Require(fields.Length == 2 && _setup.Mode == "host" && _evidence.Armed && !_stopping);
                    var buttonNonce = DistinctNonce(_child.Attempt, stage.Run, stage.Begin);
                    _stop.RequestHost(_child.Attempt, stage.Run, buttonNonce, _child.SendCleanup);
                    break;
                case "fault":
                    Require(fields.Length == 3 && _fault != null && fields[2] == _setup.Mode
                        && _evidence.Armed && !_stopping && _owner.CanUseMedia(stage.Run, _sequence));
                    var nonce = DistinctNonce(_child.Attempt, stage.Run, stage.Begin);
                    _failureStage = "observe the armed synthetic fault";
                    // Queue authority already observed before the child chooses its fault baseline.
                    _fault.Dispatch(_child.Attempt, stage.Run, stage.Begin, nonce, () => PipeClock.Read().Elapsed, _child.SendOrdinary,
                        _expiry != null && _pendingGrant.HasValue ? (Action)(() => PublishGrant(stage, PipeClock.Read().Elapsed)) : null);
                    _failureStage = "observe the armed synthetic fault";
                    break;
                default:
                    Require(false);
                    break;
            }
        }
    }

    private void MaintainOffer(long now)
    {
        if (_heartbeat?.IsCompleted == true)
        {
            Require(_owner.ObserveOffer(_heartbeat.GetAwaiter().GetResult()));
            _heartbeat = null;
        }
        if (_heartbeat == null && now >= _heartbeatAt)
        {
            _heartbeatAt = checked(now + 35_000);
            _heartbeat = ReadOfferAsync(_portal, _bearer, _offer.Generation, _heartbeatStop.Token);
        }
    }

    private void PublishActive(long now)
    {
        var stage = Volatile.Read(ref _stage);
        if (stage == null) return;
        if (ObserveTransportExpiry(PipeClock.Read()))
        {
            _failureStage = FaultLatchStage;
            Revoke(fromChild: false);
            return;
        }
        var active = _owner.ReadNativeDeadlines();
        if (!active.HasValue)
        {
            if (_last.HasValue || now >= stage.StagedUntil)
            {
                var expired = ObserveTransportExpiry(PipeClock.Read());
                if (expired) _failureStage = FaultLatchStage;
                else if (_expiry?.Committed == true) _failureStage = TransportExpiryFault.CompetingDeadlinesStage;
                else
                    _failureStage = _last.HasValue ? "maintain active visibility and grant bounds" : "complete staged BEGIN";
                Revoke(fromChild: false);
            }
            return;
        }

        // A real GRANT can cross BEGUN and owner completion, but cannot overtake
        // the first ACTIVE record with zero transport authority.
        if (!_last.HasValue)
        {
            Require(now < stage.StagedUntil && active.Value.JoinUntil == stage.JoinUntil);
            _activatedAt = active.Value.ObservedAt;
            SendActive(stage, active.Value, null);
        }
        if (_pendingGrant.HasValue)
        {
            PublishGrant(stage, now);
        }
        else if (_sequence > 0)
        {
            var approved = _owner.ReadTransportDeadlines(stage.Run, _sequence);
            if (!approved.HasValue && ObserveTransportExpiry(PipeClock.Read()))
            {
                _failureStage = FaultLatchStage;
                Revoke(fromChild: false);
                return;
            }
            if (!approved.HasValue && _expiry?.Committed == true) _failureStage = TransportExpiryFault.CompetingDeadlinesStage;
            Require(approved.HasValue);
            SendActive(stage, approved.Value.Bounds, approved.Value);
        }
        else
        {
            SendActive(stage, active.Value, null);
        }

        if (!_sustained && _setup.NeedsSustained && _input && _renewals >= 2 && now - _activatedAt >= 62_000
            && _owner.CanUseMedia(stage.Run, _sequence))
        {
            _sustained = true;
            _ = _node.Send(Line("sustained", stage.Run));
        }
    }

    private void PublishGrant(StageInfo stage, long now)
    {
        var grant = _pendingGrant.Value;
        _pendingGrant = null;
        var previous = _lastTransport;
        FronteraTunnelRunTransportDeadlines? fresh = null;
        var expires = _expiry != null && grant.AfterFault;
        var until = grant.Until;
        _failureStage = expires ? "verify prior live transport grant" : "accept the time bounded transport grant";
        if (expires)
        {
            fresh = _owner.ReadTransportDeadlines(stage.Run, _sequence);
            Require(previous.HasValue && fresh.HasValue && _owner.CanUseMedia(stage.Run, _sequence));
            _failureStage = "narrow the authentic transport wall cutoff";
            until = _expiry.NarrowWallCutoff(PipeClock.Read(), grant.Sequence, grant.Until, grant.Ttl, previous.Value, fresh.Value);
            _failureStage = "accept the narrowed transport grant";
        }
        Require(now < _lastWireUntil && _owner.ReceiveTransportGrant(stage.Run, grant.Sequence, grant.Elapsed, until, grant.Ttl)
            && _owner.CanUseMedia(stage.Run, grant.Sequence));
        var approved = _owner.ReadTransportDeadlines(stage.Run, grant.Sequence);
        Require(approved.HasValue);
        _sequence = grant.Sequence;
        SendActive(stage, approved.Value.Bounds, approved.Value);
        if (expires) _expiry.Commit(previous.Value, fresh.Value, _lastTransport.Value, until, _owner.CanUseMedia(stage.Run, _sequence));
        _failureStage = expires ? FaultLatchStage : "maintain active media and visibility";
    }

    private bool ObserveTransportExpiry(FronteraTunnelRunTime now)
        => _expiry != null && (_expiry.Expired || !_stopping
            && _expiry.ObserveExpiry(now, () => _owner.CanUseMedia(_prepare, _sequence), PipeClock.Read));

    private void SendActive(StageInfo stage, FronteraTunnelRunDeadlines current, FronteraTunnelRunTransportDeadlines? granted)
    {
        var old = _last;
        var previousGrant = _lastTransport;
        var hard = Math.Min(current.HardUntil, old?.HardUntil ?? stage.HardUntil);
        var bounds = new FronteraTunnelRunDeadlines(current.Run, current.Sequence, current.ObservedAt, current.ObservedUnix,
            current.NativeUntil, current.PollUntil, current.OfferUntil, hard, current.VisibleUntil, current.JoinUntil);
        if (granted.HasValue)
        {
            var latest = granted.Value;
            var until = latest.TransportUntil;
            var wall = latest.TransportUntilUnix;
            if (previousGrant?.GrantSequence == latest.GrantSequence)
            {
                until = Math.Min(until, previousGrant.Value.TransportUntil);
                wall = Math.Min(wall, previousGrant.Value.TransportUntilUnix);
            }
            granted = new FronteraTunnelRunTransportDeadlines(bounds, latest.GrantSequence, until, wall);
        }

        if (old.HasValue && Equivalent(old.Value, bounds) && previousGrant?.GrantSequence == granted?.GrantSequence
            && previousGrant?.TransportUntil == granted?.TransportUntil && previousGrant?.TransportUntilUnix == granted?.TransportUntilUnix)
            return;

        Require(current.Run == stage.Run && (!old.HasValue || (bounds.Sequence > old.Value.Sequence
            && bounds.ObservedAt < _lastWireUntil)) && !_stopping);
        if (old.HasValue && bounds.NativeUntil > old.Value.NativeUntil) _renewals++;
        _last = bounds;
        _lastTransport = granted;
        _lastWireUntil = granted?.Until ?? bounds.Until;
        if (_expiry?.Committed == true) _expiry.Update(granted.Value);
        _ = _child.SendOrdinary(Active(_child.Attempt, stage.Begin, bounds, stage.JoinUntil, granted));
        if (_expiry?.Committed == true) _failureStage = FaultLatchStage;
    }

    private static bool Equivalent(FronteraTunnelRunDeadlines left, FronteraTunnelRunDeadlines right)
        => left.NativeUntil == right.NativeUntil && left.PollUntil == right.PollUntil && left.OfferUntil == right.OfferUntil
            && left.HardUntil == right.HardUntil && left.VisibleUntil == right.VisibleUntil && left.JoinUntil == right.JoinUntil;

    private void Revoke(bool fromChild)
    {
        if (!_stopping)
        {
            _stopping = true;
            _stopAt = PipeClock.Read().Elapsed;
            _pendingGrant = null;
            _child.Revoke();
            _heartbeatStop.Cancel();
            _owner.Stop();
        }
        if (!fromChild && !_stop.Seen && !_child.DrainObserved && _child.PrepareAcknowledged && !_revokeSent)
        {
            _revokeSent = true;
            _ = _child.SendCleanup(Line("FTP3", "REVOKE", _child.Attempt, _prepare));
        }
    }

    private async Task FinishAsync(CancellationToken cancellation)
    {
        if (_expiry != null) _failureStage = FaultCloseStage;
        await _child.CheckExitAsync(cancellation);
        if (_expiry != null) _failureStage = "verify independent Stop and cleanup";
        Require(_child.QueueSettled && _input && (!_setup.NeedsSustained || _sustained)
            && (_setup.Mode != "host" || _stop.HostQualified) && (_fault == null || _fault.Complete));
        var receipt = _owner.StopReceipt;
        var drain = _owner.StopDrained;
        var ended = _evidence.ConfirmedEnded;
        var confirmed = _setup.Mode == "viewer" || _setup.Mode == "host" || _setup.Mode == "panel" || _setup.Mode == "expiry";
        var expectsReceipt = confirmed || _setup.ExpectsUnconfirmedEnded;
        var expectsLocal = confirmed || _setup.Mode == "lost";
        var expectsEnded = expectsLocal;
        var local = _child.PositiveDrain;
        Require(receipt == expectsReceipt && drain == confirmed && ended == expectsEnded && local == expectsLocal
            && (!_setup.ExpectsUnconfirmedEnded || _evidence.UnconfirmedEnded));
        await Within(_node.Send(Line("result", _stage.Run, local ? 1 : 0, receipt ? 1 : 0, drain ? 1 : 0, ended ? 1 : 0)),
            2500, cancellation);
    }

    internal static async Task<FronteraTunnelOffer> ReadOfferAsync(PinnedPortal portal, string bearer, long generation,
        CancellationToken cancellation)
    {
        var heartbeat = await portal.HeartbeatAsync(bearer, cancellation);
        Require(FronteraTunnelOffer.TryRead(heartbeat, portal.Origin, bearer, Agent, PipeClock.Read().Elapsed, out var offer)
            && offer.Generation == generation && offer.MatchesGeneration(1, 23, Agent, generation));
        return offer;
    }

    public Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
    {
        _failureStage = "validate private panel visibility";
        return _child.PresentAsync(attempt, presentBy, launchUntil, cancellation);
    }

    public async Task<byte[]> BrokerAsync(FronteraTunnelOperation operation, byte[] request, CancellationToken cancellation)
    {
        Require(FronteraTunnelWire.TryDecode(request, out var fields) && Equals(fields["public_key"], _proof.PublicKey)
            && Equals(fields["generation"], _offer.Generation));
        var result = await _portal.DeviceAsync(_offer, request, cancellation);
        Require(FronteraTunnelWire.TryReadResponse(operation, result, out var response));
        if (operation == FronteraTunnelOperation.RegistrationOpen)
        {
            Require(_registrationLease == null && Proof.TryHex(_proof.PublicKey, 65, out var key)
                && Equals(response["binding"], Proof.Hex(Proof.Hash(key))) && Equals(response["nonce"], fields["nonce"])
                && Equals(response["generation"], _offer.Generation));
            _registrationLease = (string)response["lease"];
        }
        if (operation == FronteraTunnelOperation.Poll)
        {
            Require(_registrationLease != null && Equals(fields["lease"], _registrationLease));
            if (_child.Attempt == null && Equals(response["state"], "registered")) _initiallyRegistered = true;
        }
        return result;
    }

    public async Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation)
    {
        Require(Foreground.TryDecode(request, out var frame));
        var line = Encoding.ASCII.GetString(request, 0, request.Length - 1);
        if (frame.Type == Foreground.Kind.Prepare)
        {
            Require(_prepare == null);
            _prepare = frame.Nonce;
            _failureStage = "prepare WebView and obtain its public keys";
        }
        if (frame.Type != Foreground.Kind.Begin) return await _child.ExchangeAsync(frame, line, null, cancellation);

        _failureStage = "validate BEGIN staging";
        var peer = _child.PreparedKeys;
        Require(_stage == null && peer.Kx != null && peer.Sign != null && _prepare != null
            && frame.Fields[1] == _child.Attempt && frame.Fields[6] == _offer.Origin
            && frame.Fields[7] == "wss://127.0.0.1:" + _setup.HostPort.ToString(CultureInfo.InvariantCulture));
        var staged = _owner.ReadStagingDeadlines(_child.Attempt, _prepare, frame.Nonce);
        Require(staged.HasValue && staged.Value.Bounds.JoinUntil.HasValue);
        var stage = new StageInfo(frame.Nonce, _prepare, staged.Value.Bounds.JoinUntil.Value,
            staged.Value.Bounds.HardUntil, staged.Value.Until);
        _evidence.Scope = new StopProofScope(_prepare, frame.Fields[2], frame.Fields[3], frame.Fields[6],
            FronteraTunnelWire.HostOrigin, frame.Fields[4], peer.Kx, peer.Sign, Number(frame.Fields[5]), stage.HardUntil);
        Volatile.Write(ref _stage, stage);
        await Within(_node.Send(Line("run", _prepare)), checked((int)(stage.StagedUntil - PipeClock.Read().Elapsed)), cancellation);

        staged = _owner.ReadStagingDeadlines(_child.Attempt, _prepare, frame.Nonce);
        Require(staged.HasValue && staged.Value.Bounds.JoinUntil == stage.JoinUntil && PipeClock.Read().Elapsed < staged.Value.Until);
        return await _child.ExchangeAsync(frame, line, Stage(staged.Value, stage.JoinUntil), cancellation);
    }

    public async Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        Require(Foreground.TryDecode(response, out var frame) && frame.Type == Foreground.Kind.StopAck);
        _stop.CheckAck(frame.Nonce);
        var remaining = checked((int)(until - PipeClock.Read().Elapsed));
        Require(remaining > 0);
        await Within(_child.SendCleanup(Encoding.ASCII.GetString(response, 0, response.Length - 1)), remaining, cancellation);
        Require(!cancellation.IsCancellationRequested && PipeClock.Read().Elapsed < until);
        _stop.AckWritten(frame.Nonce);
    }

    public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
        => DispatchDrain(ref _drainDispatched, attempt, _child.Attempt, PipeClock.Read().Elapsed, until,
            () =>
            {
                ObserveTransportExpiry(PipeClock.Read());
                Revoke(fromChild: false);
            }, () => _child.WaitForDrainAsync(cancellation));

    internal static Task<FronteraTunnelRunDrain> DispatchDrain(ref bool dispatched, string attempt, string ownerAttempt,
        long now, long until, Action revoke, Func<Task<FronteraTunnelRunDrain>> observe)
    {
        Require(!dispatched && attempt != null && attempt == ownerAttempt);
        dispatched = true;
        revoke();
        return now < until ? observe() : Task.FromResult(default(FronteraTunnelRunDrain));
    }

    public void Dispose()
    {
        _owner.Stop();
        try { _child.Dispose(); }
        finally
        {
            _heartbeatStop.Dispose();
            _proof.Dispose();
        }
    }
}
