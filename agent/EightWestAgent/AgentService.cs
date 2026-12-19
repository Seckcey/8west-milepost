using System.ServiceProcess;
using System.Threading;

namespace EightWest.Agent
{
    /// <summary>Thin ServiceBase wrapper around <see cref="Worker"/>.</summary>
    public class AgentService : ServiceBase
    {
        private readonly Worker _worker = new Worker();
        private readonly TerminalGrantReplayGuard _terminalClock;
        private int _automaticResume;

        public AgentService() : this(TerminalGrantReplayGuard.ProcessWide) { }

        internal AgentService(TerminalGrantReplayGuard terminalClock)
        {
            _terminalClock = terminalClock;
            ServiceName = Program.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanHandlePowerEvent = true;
            CanHandleSessionChangeEvent = true;
            AutoLog = true;
        }

        protected override void OnSessionChange(SessionChangeDescription changeDescription)
        {
            // Even a notification from another session is only a hint. The worker
            // independently checks the physical console and its current offer.
            _worker.SignalFronteraSession();
        }

        protected override bool OnPowerEvent(PowerBroadcastStatus status)
        {
            switch (status)
            {
                case PowerBroadcastStatus.Suspend:
                    Interlocked.Exchange(ref _automaticResume, 0);
                    break;
                case PowerBroadcastStatus.ResumeAutomatic:
                    Interlocked.Exchange(ref _automaticResume, 1);
                    _terminalClock.Resume();
                    break;
                case PowerBroadcastStatus.ResumeSuspend:
                    // User activity can follow an automatic resume for the same wake.
                    if (Interlocked.Exchange(ref _automaticResume, 0) == 0) _terminalClock.Resume();
                    break;
                case PowerBroadcastStatus.ResumeCritical:
                    _terminalClock.Resume();
                    break;
            }
            return true;
        }

        protected override void OnStart(string[] args)
        {
            RuntimeDiagnostics.Phase("service_onstart_entered");
            _worker.Start();
            RuntimeDiagnostics.Phase("service_worker_queued");
        }

        protected override void OnStop()
        {
            RuntimeDiagnostics.Phase("service_onstop_entered");
            _worker.Stop();
            RuntimeDiagnostics.Phase("service_onstop_completed");
        }

        protected override void OnShutdown()
        {
            RuntimeDiagnostics.Phase("service_onshutdown_entered");
            _worker.Stop();
            RuntimeDiagnostics.Phase("service_onshutdown_completed");
        }
    }
}
