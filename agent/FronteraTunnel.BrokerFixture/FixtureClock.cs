using System;
using System.Diagnostics;
using System.Threading;
using EightWest.Agent;

// Read continuously in real time. A stable sample during synchronous dispatch records
// the same origin as the owner, and the final tick can be observed on both sides of expiry.
internal sealed class FixtureClock
{
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();
    private readonly long _epoch = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    private long _dispatch = -1;
    private long _ceiling = long.MaxValue;

    internal long RawElapsed => _elapsed.ElapsedMilliseconds;
    internal long Dispatch => Volatile.Read(ref _dispatch);

    internal FronteraTunnelRunTime Read()
    {
        var dispatch = Dispatch;
        var elapsed = dispatch >= 0 ? dispatch : Math.Min(RawElapsed, _ceiling);
        return new FronteraTunnelRunTime(elapsed, _epoch + elapsed);
    }

    internal void BeginDispatch() => Volatile.Write(ref _dispatch, Read().Elapsed);
    internal void EndDispatch() => Volatile.Write(ref _dispatch, -1);
    internal void Limit(long elapsed) => _ceiling = elapsed;
}
