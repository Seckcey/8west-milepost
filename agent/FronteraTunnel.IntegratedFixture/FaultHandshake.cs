using System;
using System.Threading.Tasks;
using EightWest.Agent;
using static FixtureProtocol;

// The child reports the latch independently of cleanup. Neither receipt can stand in for the other.
internal sealed class FaultHandshake
{
    internal const int DetectionBudgetMs = 250;
    private readonly string _mode;
    private string _attempt, _run, _nonce;
    private long _dispatchAt;
    private Task _write;
    internal bool Dispatched => _write != null;
    internal bool Revoked { get; private set; }
    internal bool Checked { get; private set; }
    internal bool Complete => Checked && _write?.Status == TaskStatus.RanToCompletion;

    internal FaultHandshake(string mode)
    {
        Require(Supports(mode));
        _mode = mode;
    }

    internal static bool Supports(string mode)
        => mode == "panel" || mode == "expiry" || mode == "encode" || mode == "release";

    internal void Dispatch(string attempt, string run, string begin, string nonce, Func<long> clock, Func<string, Task> write,
        Action flushBeforeDispatch = null)
    {
        Require(!Dispatched && IsNonce(attempt) && IsNonce(run) && IsNonce(begin) && IsNonce(nonce)
            && nonce != attempt && nonce != run && nonce != begin);
        flushBeforeDispatch?.Invoke();
        _attempt = attempt;
        _run = run;
        _nonce = nonce;
        _dispatchAt = clock();
        _write = write(Line("FTP3", "FAULT", attempt, run, nonce, _mode));
    }

    internal long ObserveRevoked(string[] fields, long now)
    {
        Require(!Revoked && Matches(fields, "REVOKED", 8));
        var cause = Number(fields[6]);
        var revokedAt = Number(fields[7]);
        Require(_dispatchAt <= cause && cause <= revokedAt && revokedAt <= now
            && now - cause <= DetectionBudgetMs);
        Revoked = true;
        return cause;
    }

    internal void ObserveChecked(string[] fields)
    {
        Require(Revoked && !Checked && Matches(fields, "CHECKED", 6));
        Checked = true;
    }

    private bool Matches(string[] fields, string kind, int length)
        => Dispatched && fields.Length == length && fields[0] == "FTP3" && fields[1] == kind
            && fields[2] == _attempt && fields[3] == _run && fields[4] == _nonce && fields[5] == _mode;
}

internal sealed class TransportExpiryFault
{
    internal const string CompetingDeadlinesStage = "verify competing owner deadlines";
    internal const string DisabledAtCutoffStage = "observe media disabled at the transport cutoff";
    private const long ExpiryDelayMs = 450;
    private const long MinimumExpiryDelayMs = 40;
    // The Windows processes sample QPC and wall time in separate calls.
    private const long ClockSampleToleranceMs = 5;
    private readonly Action<string> _stage;
    private FronteraTunnelRunTransportDeadlines? _wire;
    private long _observedCutoff;
    internal bool Committed => _wire.HasValue;
    internal bool Expired { get; private set; }

    internal TransportExpiryFault(Action<string> stage = null) => _stage = stage;

    internal long NarrowWallCutoff(FronteraTunnelRunTime now, long nextSequence, long originalUntil, long originalTtl,
        FronteraTunnelRunTransportDeadlines previous, FronteraTunnelRunTransportDeadlines fresh)
    {
        Require(!Committed && previous.GrantSequence == fresh.GrantSequence && nextSequence == fresh.GrantSequence + 1
            && previous.Bounds.Run == fresh.Bounds.Run && now.Elapsed >= fresh.Bounds.ObservedAt
            && fresh.Bounds.ObservedAt >= previous.Bounds.ObservedAt);
        checked
        {
            var effectiveWall = Math.Max(now.Unix, fresh.Bounds.ObservedUnix + (now.Elapsed - fresh.Bounds.ObservedAt));
            var original = Math.Min(originalUntil - effectiveWall, originalTtl);
            var priorWall = Math.Min(previous.TransportUntilUnix, fresh.TransportUntilUnix) - effectiveWall;
            var priorMono = Math.Min(previous.TransportUntil, fresh.TransportUntil) - now.Elapsed;
            var competing = Math.Min(previous.Bounds.Until, fresh.Bounds.Until) - now.Elapsed;
            var remaining = Math.Min(Math.Min(original, competing), Math.Min(priorWall, priorMono));
            Require(remaining > 0);
            _stage?.Invoke("retain enough time for the narrowed transport grant");
            var delay = Math.Min(ExpiryDelayMs, remaining / 2);
            Require(delay >= MinimumExpiryDelayMs);
            return effectiveWall + delay;
        }
    }

    internal void Commit(FronteraTunnelRunTransportDeadlines previous, FronteraTunnelRunTransportDeadlines fresh,
        FronteraTunnelRunTransportDeadlines wire,
        long narrowedWall, bool live)
    {
        _stage?.Invoke("commit the narrowed transport grant");
        Require(!Committed && live && previous.GrantSequence == fresh.GrantSequence && wire.GrantSequence == previous.GrantSequence + 1
            && wire.TransportUntil < Math.Min(previous.TransportUntil, fresh.TransportUntil)
            && narrowedWall < Math.Min(previous.TransportUntilUnix, fresh.TransportUntilUnix)
            && wire.TransportUntilUnix == narrowedWall);
        _stage?.Invoke("verify the projected transport cutoff");
        var projected = checked(wire.Bounds.ObservedAt + (narrowedWall - wire.Bounds.ObservedUnix));
        Require(narrowedWall - wire.Bounds.ObservedUnix <= ExpiryDelayMs
            && wire.TransportUntil <= projected && projected - wire.TransportUntil <= ClockSampleToleranceMs);
        _stage?.Invoke(CompetingDeadlinesStage);
        Require(wire.TransportUntil < Math.Min(previous.Bounds.Until, fresh.Bounds.Until));
        Update(wire);
    }

    internal void Update(FronteraTunnelRunTransportDeadlines wire)
    {
        _stage?.Invoke(CompetingDeadlinesStage);
        Require(wire.Bounds.ObservedAt < wire.TransportUntil && wire.TransportUntil < wire.Bounds.Until
            && wire.Bounds.ObservedUnix < wire.TransportUntilUnix);
        if (_wire.HasValue)
        {
            var previous = _wire.Value;
            Require(wire.GrantSequence == previous.GrantSequence && wire.TransportUntil <= previous.TransportUntil
                && wire.TransportUntilUnix == previous.TransportUntilUnix);
        }
        _wire = wire;
    }

    internal bool ObserveExpiry(FronteraTunnelRunTime time, Func<bool> canUseMedia,
        Func<FronteraTunnelRunTime> readTime)
    {
        if (Expired || !_wire.HasValue) return Expired;
        var wire = _wire.Value;
        var cutoff = EffectiveCutoff(wire, time);
        if (time.Elapsed < cutoff) return false;
        _stage?.Invoke(DisabledAtCutoffStage);
        Require(time.Elapsed - cutoff <= FaultHandshake.DetectionBudgetMs && !canUseMedia());
        var observed = readTime();
        var observedCutoff = Math.Min(cutoff, EffectiveCutoff(wire, observed));
        Require(observed.Elapsed >= time.Elapsed && observed.Unix >= time.Unix);
        _stage?.Invoke(CompetingDeadlinesStage);
        Require(observed.Elapsed < wire.Bounds.Until);
        _stage?.Invoke(DisabledAtCutoffStage);
        Require(observed.Elapsed - observedCutoff <= FaultHandshake.DetectionBudgetMs);
        _observedCutoff = observedCutoff;
        Expired = true;
        return true;
    }

    internal void CheckCause(long cause, FronteraTunnelRunTime seen)
    {
        _stage?.Invoke("match the child transport cutoff");
        Require(Expired && _wire.HasValue);
        var cutoff = Math.Min(_observedCutoff, EffectiveCutoff(_wire.Value, seen));
        Require(Math.Abs(cause - cutoff) <= ClockSampleToleranceMs
            && seen.Elapsed >= cutoff && seen.Elapsed - cutoff <= FaultHandshake.DetectionBudgetMs);
    }

    private static long EffectiveCutoff(FronteraTunnelRunTransportDeadlines wire, FronteraTunnelRunTime seen)
        => Math.Min(wire.TransportUntil, checked(seen.Elapsed + (wire.TransportUntilUnix - seen.Unix)));
}
