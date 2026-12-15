using System;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    internal static class FronteraCompanionHandoff
    {
        // The verified Companion owns readiness until the verified helper is actually published.
        // Any further bytes, EOF or read failure end the one-use Companion connection.
        internal static async Task<TResult> CompleteAsync<TCandidate, TResult>(Task companionEnded,
            Func<CancellationToken, Task<TCandidate>> authenticate, Func<TCandidate, Func<bool>, TResult> publish,
            Func<bool> companionCurrent, CancellationToken cancellation)
            where TCandidate : class where TResult : class
        {
            using (var admission = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                bool Connected() => !companionEnded.IsCompleted && !admission.IsCancellationRequested;
                if (!Connected() || !companionCurrent()) return null;
                var helper = authenticate(admission.Token);
                if (await Task.WhenAny(helper, companionEnded).ConfigureAwait(false) == companionEnded) admission.Cancel();
                var candidate = await helper.ConfigureAwait(false);
                return candidate != null && Connected() && companionCurrent() ? publish(candidate, Connected) : null;
            }
        }
    }
}
