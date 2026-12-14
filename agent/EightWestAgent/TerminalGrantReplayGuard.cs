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
        internal const int MaxSpans = 4;
        private const int Tolerance = 5, AgreementSeconds = 600;
        private const int Window = TerminalManager.MaxGrantFutureSecs;

        internal sealed class Span
        {
            public long from, to;
        }

        public long est, tick;
        public string boot;
        public Span open;
        public List<Span> closed = new List<Span>();
        private long _lastWall, _agreementWall, _agreementMono, _floor;

        internal string Encode() => new JavaScriptSerializer().Serialize(this);

        internal static TerminalClockState Decode(string value)
        {
            var json = new JavaScriptSerializer { MaxJsonLength = 4096, RecursionLimit = 6 };
            var state = json.Deserialize<TerminalClockState>(value);
            // Only the agent's own representation is valid, including all required fields.
            if (state == null || state.Encode() != value || state.est <= 0 || state.est > 253402300799L
                || state.tick < 0 || state.tick > (long)(ulong.MaxValue / 1000)
                || (state.boot != null && !Guid.TryParseExact(state.boot, "N", out _))
                || (state.open != null && !Valid(state.open))
                || state.closed == null || state.closed.Count > MaxSpans || state.closed.Exists(s => !Valid(s)))
                throw new InvalidDataException();
            return state;
        }

        private static bool Valid(Span span) =>
            span != null && span.from > 0 && span.from <= span.to && span.to <= 253402300799L;

        internal void Start(long wall, long mono, bool persisted, string identity = null)
        {
            if (identity != null && boot == identity && mono >= tick) est += mono - tick;
            boot = identity;
            _lastWall = _agreementWall = wall;
            tick = _agreementMono = mono;
            if (persisted) _floor = est + Window;
            if (open != null) Close(open.to);
            if (wall > est + Tolerance) open = new Span { from = wall, to = wall };
        }

        internal void Advance(long mono, long? wall)
        {
            var elapsed = mono - tick;
            var projected = _lastWall + elapsed;
            var now = wall ?? projected;
            var gap = now - projected;
            est += elapsed;
            if (gap < -Tolerance && open != null) Close(projected);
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
                est = Math.Max(est, now);
                if (open != null && open.to <= est) open = null;
                closed.RemoveAll(span => span.to + Window <= est);
                _agreementWall = now;
                _agreementMono = mono;
            }

            if (open == null && now > est + Tolerance) open = new Span { from = now, to = now };
            if (open != null) open.to = Math.Max(open.to, now);
            _lastWall = now;
            tick = mono;
        }

        private void Close(long projected)
        {
            open.to = Math.Max(open.to, projected);
            closed.Add(open);
            open = null;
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
        private const int SaveSeconds = 30;

        /// <summary>The one memory the running service uses, for the life of the process.</summary>
        public static readonly TerminalGrantReplayGuard ProcessWide = new TerminalGrantReplayGuard();

        private readonly object _gate = new object();
        private readonly Dictionary<string, long> _expiryByNonce = new Dictionary<string, long>(StringComparer.Ordinal);
        private readonly Func<long> _monotonicSeconds;
        private readonly Action<string> _warn;
        private readonly int _capacity;
        private long _lastMono;
        private TerminalClockState _clock;
        private ITerminalClockFile _file;
        private Func<long> _wallSeconds;
        private string _boot, _saved;
        private long _savedTick;
        private bool _storageFailed;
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
                return true;
            }
        }

        private long MonoLocked()
        {
            long mono;
            try { mono = _monotonicSeconds(); }
            catch { mono = _lastMono; }
            if (mono > _lastMono) _lastMono = mono;   // a timer that steps back is held at its highest value
            return _lastMono;
        }

        private void AdvanceLocked(long? wall = null, bool flush = false)
        {
            try
            {
                var stored = _file?.Read();
                if (_storageFailed && stored != null) return;
                var mono = MonoLocked();
                if (_file != null) wall = _wallSeconds();
                if (_clock == null || (_file != null && stored == null))
                {
                    if (!wall.HasValue) return;
                    _saved = stored;
                    _clock = stored == null ? new TerminalClockState { est = wall.Value }
                        : TerminalClockState.Decode(stored);
                    _clock.Start(wall.Value, mono, _file != null, _boot);
                    flush = true;
                }
                else
                {
                    if (stored != _saved) throw new InvalidDataException();
                    var previous = _clock.open;
                    _clock.Advance(mono, wall);
                    flush |= previous != _clock.open || mono - _savedTick >= SaveSeconds;
                }
                if (_file != null && flush)
                {
                    var value = _clock.Encode();
                    if (value != _saved) _file.Write(value, _saved != null);
                    _saved = value;
                    _savedTick = mono;
                    _storageFailed = false;
                }
            }
            catch
            {
                ClockFailedLocked();
                return;
            }
            if (_expiryByNonce.Count == 0) return;
            foreach (var nonce in new List<string>(_expiryByNonce.Keys))
                if (_expiryByNonce[nonce] + TerminalManager.GrantReplayClockSkewSecs <= _clock.est)
                    _expiryByNonce.Remove(nonce);
        }

        private void ClockFailedLocked()
        {
            if (_storageFailed) return;
            _storageFailed = true;
            try { _warn("Terminal: clock storage is unavailable. Terminal grants are refused."); }
            catch { }
        }

        private bool RefusedLocked(string snonce, long expiryUnix, long mono)
        {
            if (_storageFailed || string.IsNullOrEmpty(snonce)) return true;
            if (_clock != null && _clock.Refuses(expiryUnix)) return true;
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
