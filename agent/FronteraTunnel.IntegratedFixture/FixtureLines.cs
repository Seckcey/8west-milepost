using System;
using System.Collections.Concurrent;
using System.IO;
using System.Diagnostics;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using static FixtureProtocol;

// Synchronous anonymous pipes are isolated from the owner scheduler and the UI.
// One writer drains a bounded queue, and one reader never waits for that writer.
internal sealed class FixtureLines : IDisposable
{
    private const int QueueLimit = 16;
    private readonly BlockingCollection<string> _incoming = new BlockingCollection<string>(QueueLimit);
    private readonly BlockingCollection<Packet> _outgoing = new BlockingCollection<Packet>(QueueLimit);
    private readonly Stream _source, _target;
    private readonly int _limit;
    private readonly Task _reader, _writer;
    private volatile bool _closed, _ordinaryRevoked;
    private long _writeAt = -1;

    internal FixtureLines(Stream source, Stream target, int limit)
    {
        _source = source;
        _target = target;
        _limit = limit;
        _reader = Task.Factory.StartNew(Read, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        _writer = Task.Factory.StartNew(Write, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    internal bool Ended => _incoming.IsCompleted;
    internal bool Broken
    {
        get
        {
            var writtenSince = Volatile.Read(ref _writeAt);
            return _reader.IsFaulted || _writer.IsFaulted || (writtenSince >= 0
                && Stopwatch.GetTimestamp() - writtenSince >= 2 * Stopwatch.Frequency);
        }
    }
    internal bool TryRead(out string line) => _incoming.TryTake(out line);

    internal async Task<string> WaitAsync(int milliseconds, CancellationToken cancellation)
    {
        var end = checked(PipeClock.Read().Elapsed + milliseconds);
        while (PipeClock.Read().Elapsed < end)
        {
            if (TryRead(out var line)) return line;
            Require(!Broken && !Ended);
            await Task.Delay(5, cancellation);
        }
        throw new TimeoutException();
    }

    private sealed class Packet
    {
        internal readonly byte[][] Lines;
        internal readonly bool Ordinary;
        internal readonly TaskCompletionSource<bool> Written =
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Packet(byte[][] lines, bool ordinary) { Lines = lines; Ordinary = ordinary; }
    }

    internal Task Send(params string[] lines) => Enqueue(false, lines);
    internal Task SendOrdinary(params string[] lines) => Enqueue(true, lines);

    private Task Enqueue(bool ordinary, string[] lines)
    {
        Require(!_closed && !Broken && lines.Length > 0 && lines.Length <= 2);
        if (ordinary && _ordinaryRevoked) return Task.FromCanceled(new CancellationToken(true));
        var encoded = new byte[lines.Length][];
        for (int index = 0; index < lines.Length; index++)
        {
            var line = lines[index];
            Require(line.Length > 0 && line.Length < _limit);
            foreach (var ch in line) Require(ch >= 32 && ch <= 126);
            encoded[index] = Encoding.ASCII.GetBytes(line + "\n");
        }
        var packet = new Packet(encoded, ordinary);
        Require(_outgoing.TryAdd(packet));
        return packet.Written.Task;
    }

    private void Read()
    {
        var buffer = new byte[_limit];
        try
        {
            while (!_closed)
            {
                var line = ReadLine(_source, buffer);
                if (line == null) return;
                Require(_incoming.TryAdd(line));
            }
        }
        catch (IOException) when (_closed) { }
        catch (ObjectDisposedException) when (_closed) { }
        finally { _incoming.CompleteAdding(); }
    }

    internal static string ReadLine(Stream source, byte[] buffer)
    {
        for (int offset = 0; offset < buffer.Length; offset++)
        {
            var value = source.ReadByte();
            if (value == -1 && offset == 0) return null;
            if (value == 10)
            {
                Require(offset != 0);
                return Encoding.ASCII.GetString(buffer, 0, offset);
            }
            Require(value >= 32 && value <= 126);
            buffer[offset] = (byte)value;
        }
        throw new InvalidDataException("private fixture line exceeded its bound");
    }

    private void Write()
    {
        try
        {
            foreach (var packet in _outgoing.GetConsumingEnumerable())
            {
                try
                {
                    Require(!_closed);
                    if (packet.Ordinary && _ordinaryRevoked)
                    {
                        packet.Written.TrySetCanceled();
                        continue;
                    }
                    Volatile.Write(ref _writeAt, Stopwatch.GetTimestamp());
                    foreach (var bytes in packet.Lines) _target.Write(bytes, 0, bytes.Length);
                    _target.Flush();
                    packet.Written.TrySetResult(true);
                }
                catch
                {
                    packet.Written.TrySetCanceled();
                    throw;
                }
                finally { Volatile.Write(ref _writeAt, -1); }
            }
        }
        finally
        {
            _outgoing.CompleteAdding();
            while (_outgoing.TryTake(out var abandoned)) abandoned.Written.TrySetCanceled();
        }
    }

    internal void RevokeOrdinary() => _ordinaryRevoked = true;

    internal async Task<bool> DiscardUntilEndedAsync(int milliseconds)
    {
        var until = checked(PipeClock.Read().Elapsed + milliseconds);
        while (PipeClock.Read().Elapsed < until)
        {
            for (int count = 0; count < QueueLimit && _incoming.TryTake(out _); count++) { }
            if (Ended) return true;
            await Task.Delay(8);
        }
        return false;
    }

    internal async Task CloseCleanlyAsync(CancellationToken cancellation)
    {
        CompleteWrites();
        await Within(_writer, 1500, cancellation);
        Require(!Broken && _outgoing.Count == 0);
        _target.Dispose();
        await Within(_reader, 1500, cancellation);
        Require(!Broken && Ended && !_incoming.TryTake(out _));
    }

    private void CompleteWrites() => _outgoing.CompleteAdding();

    public void Dispose()
    {
        _closed = true;
        CompleteWrites();
        // The child launcher closes/kills its owned process before disposing its streams.
        // Standard input stays separately owned by Program; no synchronous read joins here.
        if (_reader.IsFaulted) _ = _reader.Exception;
        if (_writer.IsFaulted) _ = _writer.Exception;
    }
}
