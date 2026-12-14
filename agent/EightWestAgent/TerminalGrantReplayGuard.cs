using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    internal sealed class TerminalClockState
    {
        internal const int MaxSpans = 16;
        internal const int SaveSeconds = 30;
        internal const int SaveMargin = 5;
        private const int Tolerance = 5, AgreementSeconds = 600;
        private const int Window = TerminalManager.MaxGrantFutureSecs;
        private const long MaxUnixTime = 253402300799L;

        internal sealed class Span
        {
            public long from, to;
        }

        public long est, tick;
        public string boot;
        public bool adopted;
        public Span open;
        public List<Span> closed = new List<Span>();
        private long _lastWall, _agreementWall, _agreementMono, _floor;
        internal bool Ahead => adopted && _lastWall < est - Tolerance;

        internal string Encode() => new JavaScriptSerializer().Serialize(this);

        internal static TerminalClockState Decode(string value)
        {
            var json = new JavaScriptSerializer { MaxJsonLength = 4096, RecursionLimit = 6 };
            if (!(json.DeserializeObject(value) is Dictionary<string, object> data)
                || !data.TryGetValue("boot", out var id) || (id != null && !Guid.TryParseExact(id as string, "N", out _))
                || !data.TryGetValue("open", out var active)
                || !data.TryGetValue("closed", out var spans) || !(spans is object[] history) || history.Length > MaxSpans
                || (data.TryGetValue("adopted", out var adopted) && !(adopted is bool)))
                throw new InvalidDataException();
            var state = new TerminalClockState
            {
                est = Seconds(data, "est"), tick = Seconds(data, "tick"), boot = (string)id,
                adopted = adopted is bool ahead && ahead, open = active == null ? null : ReadSpan(active)
            };
            foreach (var span in history) state.closed.Add(ReadSpan(span));
            return state;
        }

        private static long Seconds(Dictionary<string, object> data, string name)
        {
            if (!data.TryGetValue(name, out var value) || (!(value is int) && !(value is long)))
                throw new InvalidDataException();
            var seconds = Convert.ToInt64(value);
            if (name == "tick" ? seconds < 0 || seconds > (long)(ulong.MaxValue / 1000)
                : seconds <= 0 || seconds > MaxUnixTime) throw new InvalidDataException();
            return seconds;
        }

        private static Span ReadSpan(object value)
        {
            if (!(value is Dictionary<string, object> fields)) throw new InvalidDataException();
            var span = new Span { from = Seconds(fields, "from"), to = Seconds(fields, "to") };
            if (span.from > span.to) throw new InvalidDataException();
            return span;
        }

        internal void Start(long wall, long mono, bool persisted, string identity = null)
        {
            var elapsed = identity != null && boot == identity && mono >= tick ? mono - tick : 0;
            est += elapsed;
            boot = identity;
            _lastWall = _agreementWall = wall;
            tick = _agreementMono = mono;
            if (persisted) _floor = est + Window + SaveSeconds + SaveMargin + 1;
            if (open != null) Close(open.to + elapsed);
            if (wall > est + Tolerance) open = new Span { from = wall, to = wall };
        }

        internal void Advance(long mono, long? wall)
        {
            var elapsed = mono - tick;
            var projected = _lastWall + elapsed;
            var now = wall ?? projected;
            var gap = now - projected;
            est += elapsed;
            if (open != null)
            {
                // Carry the highest reading forward between samples, including small adjustments.
                var high = open.to + elapsed;
                if (now < high - Tolerance || now > high + Window) Close(high);
                else open.to = Math.Max(high, now);
            }
            if (gap > Tolerance) _floor = Math.Max(_floor, est + Window);

            // Compare the whole interval too, so small adjustments cannot add up to a step.
            var duration = mono - _agreementMono;
            if (Math.Abs(gap) > Tolerance || Math.Abs(now - (_agreementWall + duration)) > Tolerance)
            {
                _agreementWall = now;
                _agreementMono = mono;
            }
            else if (duration >= AgreementSeconds)
            {
                if (now > est + Tolerance) adopted = true;
                est = Math.Max(est, now);
                if (open != null && open.to <= est) open = null;
                closed.RemoveAll(span => span.to + Window <= est);
                _agreementWall = now;
                _agreementMono = mono;
            }

            if (open == null && now > est + Tolerance) open = new Span { from = now, to = now };
            _lastWall = now;
            tick = mono;
        }

        private void Close(long projected)
        {
            open.to = Math.Max(open.to, projected);
            closed.Add(open);
            open = null;
            if (closed.Count <= MaxSpans) return;
            closed.RemoveAll(span => span.to + Window <= est);
            if (closed.Count <= MaxSpans) return;

            closed.Sort((a, b) => a.from.CompareTo(b.from));
            int nearest = 0;
            for (int i = 1; i < closed.Count - 1; i++)
                if (closed[i + 1].from - closed[i].to < closed[nearest + 1].from - closed[nearest].to)
                    nearest = i;
            closed[nearest].to = Math.Max(closed[nearest].to, closed[nearest + 1].to);
            closed.RemoveAt(nearest + 1);
        }

        internal bool Refuses(long expiry)
        {
            if (expiry <= Math.Max(_floor, est)) return true;
            foreach (var span in closed)
                if (expiry >= span.from && expiry <= span.to + Window) return true;
            return false;
        }
    }

    /// <summary>Serializes grant decisions and nonce retention across realtime clients.</summary>
    public sealed class TerminalGrantReplayGuard
    {
        private const long FullWarningEverySecs = 60;
        private const int SaveSeconds = TerminalClockState.SaveSeconds;

        /// <summary>The one memory the running service uses, for the life of the process.</summary>
        public static readonly TerminalGrantReplayGuard ProcessWide = new TerminalGrantReplayGuard();

        private readonly object _gate = new object();
        private readonly Dictionary<string, long> _expiryByNonce = new Dictionary<string, long>(StringComparer.Ordinal);
        private readonly Func<long> _monotonicSeconds;
        private readonly Action<string> _warn;
        private readonly int _capacity;
        private long _lastMono;
        private bool _elapsedFailed, _resumePending;
        private TerminalClockState _clock;
        private ITerminalClockFile _file;
        private Func<long> _wallSeconds;
        private string _boot, _saved;
        private long _savedTick = -1;
        private bool _storageFailed, _invalidStart, _savePending;
        private long? _lastAheadWarning;
        private Timer _timer;
        private bool _warnedFull;
        private long _lastFullWarningMono;

        /// <param name="monotonicSeconds">Elapsed seconds including sleep.</param>
        /// <param name="capacity">How many live grants are remembered. Default: TerminalManager.MaxUsedGrantNonces.</param>
        /// <param name="warn">Where the "memory is full" warning goes. Default: the agent log.</param>
        public TerminalGrantReplayGuard(Func<long> monotonicSeconds = null,
            int capacity = TerminalManager.MaxUsedGrantNonces, Action<string> warn = null)
        {
            _monotonicSeconds = monotonicSeconds ?? (() => (long)(GetTickCount64() / 1000));
            _capacity = capacity > 0 ? capacity : TerminalManager.MaxUsedGrantNonces;
            _warn = warn ?? (message => Log.Warn(message));
        }

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        internal void Start()
        {
            lock (_gate)
            {
                if (_file != null || _storageFailed) return;
                try
                {
                    var testing = AgentState.StorageDirectoryOverrideForTests != null;
                    Start(new TerminalClockFile(AgentState.Dir, testing), () => DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                        testing ? () => null : (Func<string>)TerminalClockFile.ReadBootIdentity);
                    if (testing) return;
                    _timer = new Timer(_ => Tick(), null, SaveSeconds * 1000, SaveSeconds * 1000);
                    AppDomain.CurrentDomain.ProcessExit += (sender, args) =>
                    {
                        _timer.Dispose();
                        Tick();
                    };
                }
                catch { ClockFailedLocked(); }
            }
        }

        internal void Start(ITerminalClockFile file, Func<long> wallSeconds, Func<string> bootIdentity)
        {
            lock (_gate)
            {
                if (_file != null) return;
                _file = file;
                _wallSeconds = wallSeconds;
                try
                {
                    var identity = bootIdentity();
                    _boot = Guid.TryParseExact(identity, "N", out _) ? identity : null;
                }
                catch { _boot = null; }
                AdvanceLocked(flush: true);
            }
        }

        internal void Tick()
        {
            lock (_gate) AdvanceLocked(flush: true);
        }

        internal void Resume()
        {
            lock (_gate)
            {
                if (_file == null || _clock == null) return;
                _resumePending = true;
                AdvanceLocked();
            }
        }

        /// <summary>How many grants are remembered right now.</summary>
        public int Count
        {
            get { lock (_gate) return _expiryByNonce.Count; }
        }

        public void Prune()
        {
            lock (_gate) AdvanceLocked();
        }

        /// <summary>
        /// Checks the grant without spending its nonce.
        /// </summary>
        public bool WouldRefuse(string snonce, long expiryUnix)
        {
            lock (_gate)
            {
                AdvanceLocked();
                return RefusedLocked(snonce, expiryUnix, _lastMono);
            }
        }

        /// <summary>
        /// Record a grant that passed the full check as used. False when it must be refused (see
        /// WouldRefuse). Check and record are one step, so two callers can never both use one grant.
        /// </summary>
        /// <param name="wallNowUnix">The wall time the grant was checked against.</param>
        public bool TryUse(string snonce, long expiryUnix, long wallNowUnix)
        {
            lock (_gate)
            {
                AdvanceLocked(wallNowUnix);
                if (RefusedLocked(snonce, expiryUnix, _lastMono)) return false;
                _expiryByNonce.Add(snonce, expiryUnix);
                if (_file != null) SaveLocked(spent: true);
                return true;
            }
        }

        private bool TryReadElapsedLocked()
        {
            try
            {
                var mono = _monotonicSeconds();
                if (mono > _lastMono) _lastMono = mono;
                _elapsedFailed = false;
                return true;
            }
            catch
            {
                if (!_elapsedFailed)
                    try { _warn("Terminal: the elapsed clock is unavailable. Terminal grants are refused."); } catch { }
                _elapsedFailed = true;
                return false;
            }
        }

        private void AdvanceLocked(long? wall = null, bool flush = false)
        {
            try
            {
                if (_elapsedFailed && _clock == null) return;
                if (_invalidStart && !_file.IsMissing()) return;
                var stored = _clock == null ? _file?.Read() : null;
                if (!TryReadElapsedLocked()) return;
                var mono = _lastMono;
                if (_file != null) wall = _wallSeconds();
                if (_clock == null)
                {
                    if (!wall.HasValue) return;
                    _saved = stored;
                    try
                    {
                        _clock = stored == null ? new TerminalClockState { est = wall.Value, adopted = _file != null }
                            : TerminalClockState.Decode(stored);
                    }
                    catch { throw new InvalidDataException(); }
                    if (_boot != null && _clock.boot == _boot && mono >= _clock.tick) _savedTick = _clock.tick;
                    _clock.Start(wall.Value, mono, _file != null, _boot);
                    _invalidStart = false;
                    flush = true;
                }
                else
                {
                    var previous = _clock.open;
                    if (_resumePending)
                    {
                        _clock.Start(wall.Value, mono, true, _boot);
                        _resumePending = false;
                        flush = true;
                    }
                    else _clock.Advance(mono, wall);
                    flush |= previous != _clock.open || mono - _savedTick >= SaveSeconds;
                }
                if (_clock.Ahead && !_lastAheadWarning.HasValue) WarnAheadLocked();
                if (_file != null && (flush || _savePending)) SaveLocked();
            }
            catch (Exception ex)
            {
                if (_clock == null && !_invalidStart && (ex is InvalidDataException || ex is System.Text.DecoderFallbackException))
                {
                    _invalidStart = true;
                    _storageFailed = false;
                }
                ClockFailedLocked();
                return;
            }
            if (_expiryByNonce.Count == 0) return;
            foreach (var nonce in new List<string>(_expiryByNonce.Keys))
                if (_expiryByNonce[nonce] + TerminalManager.GrantReplayClockSkewSecs <= _clock.est)
                    _expiryByNonce.Remove(nonce);
        }

        private void SaveLocked(bool spent = false)
        {
            try
            {
                var value = _clock.Encode();
                if (spent || _savePending || value != _saved) _file.Write(value, _saved != null);
                _saved = value;
                _savedTick = _clock.tick;
                _savePending = _storageFailed = false;
            }
            catch
            {
                if (!_savePending)
                    try { _warn("Terminal: clock save failed. Retrying on the next tick or open."); } catch { }
                _savePending = true;
                _storageFailed = _savedTick < 0 || _clock.tick - _savedTick > SaveSeconds + TerminalClockState.SaveMargin;
            }
        }

        private void ClockFailedLocked()
        {
            if (_storageFailed) return;
            _storageFailed = true;
            try
            {
                _warn(_invalidStart
                    ? "Terminal: invalid clock file or permissions. Grants are refused until an administrator removes terminal-clock.json."
                    : "Terminal: clock storage is unavailable. Terminal grants are refused.");
            }
            catch { }
        }

        private void WarnAheadLocked()
        {
            _lastAheadWarning = _lastMono;
            try { _warn("Terminal: the saved clock estimate is ahead of Windows time. "
                + "Grants expiring at or before that estimate are refused. "
                + "Set the clock right, then ask 8 West IT support to reset the terminal clock record."); }
            catch { }
        }

        private bool RefusedLocked(string snonce, long expiryUnix, long mono)
        {
            if (_elapsedFailed) return true;
            if (_storageFailed || string.IsNullOrEmpty(snonce)) return true;
            if (_clock != null && _clock.Refuses(expiryUnix))
            {
                if (_clock.Ahead && expiryUnix <= _clock.est && mono - _lastAheadWarning >= 3600)
                    WarnAheadLocked();
                return true;
            }
            if (_expiryByNonce.ContainsKey(snonce)) return true;
            if (_expiryByNonce.Count >= _capacity)
            {
                if (!_warnedFull || mono - _lastFullWarningMono >= FullWarningEverySecs)
                {
                    _warnedFull = true;
                    _lastFullWarningMono = mono;
                    try
                    {
                        _warn("Terminal: the memory of used terminal grants is full (" + _capacity
                            + "). New terminal sessions are refused until older grants expire.");
                    }
                    catch { }
                }
                return true;
            }
            return false;
        }
    }
}
