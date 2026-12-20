using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    // Independent foreground I/O. A dispatched operation settles even when cancellation races its response.
    internal interface IFronteraTunnelRunForeground
    {
        Task<FronteraTunnelForeground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation);
        Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation);
        Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation);
        Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation);
    }

    // Synthetic fixtures keep their original byte-oriented broker transport.
    internal interface IFronteraTunnelRunIo : IFronteraTunnelRunForeground
    {
        Task<byte[]> BrokerAsync(FronteraTunnelOperation operation, byte[] request, CancellationToken cancellation);
    }

    internal readonly struct FronteraTunnelRunDrain
    {
        internal readonly bool WorkSettled, HeldInputsReleased, BuffersReturned;

        internal FronteraTunnelRunDrain(bool workSettled, bool heldInputsReleased, bool buffersReturned)
        {
            WorkSettled = workSettled;
            HeldInputsReleased = heldInputsReleased;
            BuffersReturned = buffersReturned;
        }

        internal bool Confirmed => WorkSettled && HeldInputsReleased && BuffersReturned;
        internal FronteraTunnelRunDrain WithPeerAccount(bool complete)
            => new FronteraTunnelRunDrain(WorkSettled && complete, HeldInputsReleased, BuffersReturned);
    }

    internal interface IFronteraTunnelRunSigner
    {
        string PublicKey { get; }
        bool TryReadLaunch(Dictionary<string, object> reply, out FronteraTunnelProof.Launch launch);
        // A successful signer reports acquisition before publishing the asynchronous result.
        Task<string> SignLaunchAsync(FronteraTunnelProof.Launch launch, Action acquired, CancellationToken cancellation);
        bool TryReadRegistration(Dictionary<string, object> reply, FronteraTunnelProof.Launch launch,
            out FronteraTunnelProof.Registration registration);
        Task<string> SignRegistrationAsync(FronteraTunnelProof.Registration registration, string kx, string sign,
            CancellationToken cancellation);
        bool TryReadHostBootstrap(Dictionary<string, object> reply, FronteraTunnelProof.Registration registration,
            out FronteraTunnelProof.HostBootstrap bootstrap);
        Task<string> SignRenewalAsync(Dictionary<string, object> reply, FronteraTunnelProof.HostBootstrap bootstrap,
            CancellationToken cancellation);
        bool FinishRun(FronteraTunnelProof.Launch launch);
    }

    internal sealed class FronteraTunnelRunProofSigner : IFronteraTunnelRunSigner
    {
        private readonly FronteraTunnelProof _proof;

        internal FronteraTunnelRunProofSigner(FronteraTunnelProof proof) { _proof = proof; }
        public string PublicKey => _proof.PublicKey;
        public bool TryReadLaunch(Dictionary<string, object> reply, out FronteraTunnelProof.Launch launch)
            => _proof.TryReadLaunch(reply, out launch);
        public Task<string> SignLaunchAsync(FronteraTunnelProof.Launch launch, Action acquired, CancellationToken cancellation)
        {
            if (cancellation.IsCancellationRequested || !_proof.TrySignLaunch(launch, out var signed))
                return Task.FromResult<string>(null);
            acquired();
            return Task.FromResult(signed);
        }
        public bool TryReadRegistration(Dictionary<string, object> reply, FronteraTunnelProof.Launch launch,
            out FronteraTunnelProof.Registration registration) => _proof.TryReadRegistration(reply, launch, out registration);
        public Task<string> SignRegistrationAsync(FronteraTunnelProof.Registration registration, string kx, string sign,
            CancellationToken cancellation) => Task.FromResult(!cancellation.IsCancellationRequested
                && _proof.TrySignRegistration(registration, kx, sign, out var signed) ? signed : null);
        public bool TryReadHostBootstrap(Dictionary<string, object> reply, FronteraTunnelProof.Registration registration,
            out FronteraTunnelProof.HostBootstrap bootstrap) => _proof.TryReadHostBootstrap(reply, registration, out bootstrap);
        public Task<string> SignRenewalAsync(Dictionary<string, object> reply, FronteraTunnelProof.HostBootstrap bootstrap,
            CancellationToken cancellation) => Task.FromResult(!cancellation.IsCancellationRequested
                && _proof.TrySignRenewal(reply, bootstrap, out var signed) ? signed : null);
        public bool FinishRun(FronteraTunnelProof.Launch launch) => _proof.FinishRun(launch);
    }
}
