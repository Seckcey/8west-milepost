using System.Threading;
using System.Threading.Tasks;
using EightWest.Agent;
using Frontera.StopProof;
using static FixtureProtocol;

// This collector has no authority over revocation or local drain. Receipt delivery
// is separate from both verifier subprocess completion and browser teardown.
internal sealed class StopEvidence
{
    private StopProofAttempt _verification;
    private byte[] _manifest, _stop, _ended;
    private Task<StopProofReceipt> _stopTask;
    private Task<bool> _endedTask;
    private bool _recorded;
    internal long OriginalStop { get; private set; } = -1;
    internal bool Armed => OriginalStop >= 0;
    internal bool ConfirmedEnded { get; private set; }
    internal StopProofScope Scope { get; set; }

    internal void Arm(string verifier)
    {
        Require(!Armed && Scope != null);
        var time = PipeClock.Read();
        _verification = new StopProofAttempt(verifier, Scope, time.Elapsed, time.Unix, () =>
        {
            var now = PipeClock.Read();
            return new StopProofTime(now.Elapsed, now.Unix);
        });
        OriginalStop = time.Elapsed;
    }

    internal void Add(string kind, string payload, string mode)
    {
        var bytes = ProofEnvelope(payload);
        switch (kind)
        {
            case "manifest":
                Require(_manifest == null);
                _manifest = bytes;
                break;
            case "stop":
                Require(Armed && _manifest != null && _stop == null && mode != "lost" && mode != "interrupt");
                _stop = bytes;
                break;
            case "ended":
                Require(Armed && _manifest != null && _ended == null);
                _ended = bytes;
                break;
            default:
                Require(false);
                break;
        }
    }

    internal void Step(FronteraTunnelRun owner, bool locallyRevoked, CancellationToken cancellation)
    {
        if (!Armed || _manifest == null) return;
        if (_stop != null && _stopTask == null) _stopTask = _verification.VerifyStopAsync(_manifest, _stop, cancellation);
        if (_ended != null && _endedTask == null) _endedTask = _verification.VerifyConfirmedEndedAsync(_manifest, _ended, cancellation);
        if (locallyRevoked && !_recorded && _stopTask?.IsCompleted == true)
        {
            _recorded = true;
            var receipt = _stopTask.GetAwaiter().GetResult();
            if (receipt != null) _verification.TryRecordStop(receipt, owner.RecordSignedStop);
        }
        if (_endedTask?.IsCompleted == true) ConfirmedEnded = _endedTask.GetAwaiter().GetResult();
    }

    internal bool Settled(string mode, long now)
    {
        if (!Armed) return false;
        if (now >= OriginalStop + 3000 && (_stopTask == null || _stopTask.IsCompleted)
            && (_endedTask == null || _endedTask.IsCompleted)) return true;
        return _endedTask?.IsCompleted == true && (mode == "lost" || mode == "interrupt" || _recorded);
    }
}
