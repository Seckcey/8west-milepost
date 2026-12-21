using System;
using System.Runtime.InteropServices;
using EightWest.Agent;

internal static class PipeClock
{
    private static readonly long Frequency = GetFrequency();

    internal static FronteraTunnelRunTime Read()
    {
        if (!QueryPerformanceCounter(out var ticks) || ticks < 0) throw new InvalidOperationException("QPC sample");
        var millis = checked(ticks / Frequency * 1000 + (ticks % Frequency * 1000) / Frequency);
        GetSystemTimePreciseAsFileTime(out var ticksUtc);
        var unix = checked(ticksUtc / 10_000 - 11_644_473_600_000L);
        if (unix <= 0) throw new InvalidOperationException("wall clock sample");
        return new FronteraTunnelRunTime(millis, unix);
    }

    private static long GetFrequency()
    {
        if (!QueryPerformanceFrequency(out var frequency) || frequency <= 0 || frequency > long.MaxValue / 1000)
            throw new InvalidOperationException("QPC frequency");
        return frequency;
    }

    [DllImport("kernel32.dll")] private static extern bool QueryPerformanceCounter(out long ticks);
    [DllImport("kernel32.dll")] private static extern bool QueryPerformanceFrequency(out long frequency);
    [DllImport("kernel32.dll")] private static extern void GetSystemTimePreciseAsFileTime(out long ticks);
}
