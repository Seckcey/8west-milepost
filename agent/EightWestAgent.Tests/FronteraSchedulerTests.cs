using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Wire = EightWest.Agent.FronteraTunnelWire;
using Proof = EightWest.Agent.FronteraTunnelProof;
using Foreground = EightWest.Agent.FronteraTunnelForeground;
using static EightWest.Agent.Tests.FronteraHeartbeatTests;

namespace EightWest.Agent.Tests
{
    internal static class FronteraSchedulerTests
    {
        private static readonly TimeSpan Limit = TimeSpan.FromSeconds(4);
        private static readonly byte[] Registered = Encode(new { protocol = Wire.Protocol, state = "registered" });

        internal static void Run(Action<bool, string> check)
        {
            TypedRequests(check);
            OpenRetryAndExpiryProof(check);
            PollTimeoutNeedsProof(check);
            ReadinessAndProof(check);
            ExpiryOrAuthorization(check, false);
            ExpiryOrAuthorization(check, true);
            PeerReadFailure(check);
        }

        private static void TypedRequests(Action<bool, string> check)
        {
            FronteraTunnelOffer.TryRead(Reply(generation: 7), Origin, InitialBearer, 42, 100, out var offer);
            var current = offer;
            var wire = new Wire(offer, () => current, () => 100);
            var other = new Wire(offer, () => offer, () => 100);
            using (var signer = new Proof(wire))
            using (var otherSigner = new Proof(other))
            {
                var nonce = Wire.NewRegistrationNonce();
                var open = wire.Prepare(FronteraTunnelOperation.RegistrationOpen, nonce: nonce);
                check(wire.Prepare(FronteraTunnelOperation.Poll) == null, "no poll before a verified Open");
                var opening = new Call(open, default);
                check(!wire.TryAcceptRegistrationOpen(open, OpenReply(opening, Wire.NewRegistrationNonce()))
                    && wire.TryAcceptRegistrationOpen(open, OpenReply(opening)), "Open response must echo the exact nonce");
                var poll = wire.Prepare(FronteraTunnelOperation.Poll);
                var sends = 0;
                Wire.ExchangeReply Echo(Wire.Request _, CancellationToken __)
                {
                    sends++;
                    return new Wire.ExchangeReply(HttpStatusCode.OK, Registered);
                }
                check(wire.Prepare(FronteraTunnelOperation.Prove) == null
                    && !other.TryPost(poll, default, out _, out _, exchange: Echo) && sends == 0,
                    "typed broker command refuses missing fields and cannot cross to a second wire");
                check(wire.TryPost(poll, default, out _, out var parsed, exchange: Echo)
                    && sends == 1 && Equals(parsed["state"], "registered"), "typed exchange accepts its exact reply shape");
                check(!wire.TryPost(poll, default, out _, out _, exchange: (_, __) =>
                    new Wire.ExchangeReply(HttpStatusCode.OK, Encode(new { protocol = Wire.Protocol, state = "renewed" }))),
                    "typed exchange rejects the response for a different operation");
                check(!wire.TryPost(poll, default, out _, out _, exchange: (_, __) =>
                {
                    current = null;
                    return new Wire.ExchangeReply(HttpStatusCode.OK, Registered);
                }), "typed exchange rejects even a valid response after epoch withdrawal");
            }
        }

        private static void OpenRetryAndExpiryProof(Action<bool, string> check)
        {
            using (var fixture = new Fixture { ExposeOpen = true })
            {
                var rig = fixture.Rig;
                fixture.Attach(ready: true, useProof: false);
                rig.Respond(Reply(generation: 7));
                rig.Heartbeat();
                var opened = fixture.Next();
                check(opened.Request.Operation == FronteraTunnelOperation.RegistrationOpen && opened.Nonce != null
                    && opened.Lease == null, "the first broker action opens a lease before any Poll");
                opened.Finish(HttpStatusCode.ServiceUnavailable, null);
                Advance(rig, 1001);
                var replay = fixture.Next();
                check(replay.Request.Operation == FronteraTunnelOperation.RegistrationOpen && replay.Nonce == opened.Nonce
                    && replay.PublicKey == opened.PublicKey, "lost Open retries the exact nonce without sending Poll");
                Advance(rig, 14_001);
                replay.Finish(HttpStatusCode.OK, OpenReply(replay));
                var reopened = fixture.Next();
                check(reopened.Request.Operation == FronteraTunnelOperation.RegistrationOpen && reopened.Nonce != replay.Nonce,
                    "the pending admission window bounds nonce reuse and late Open replies");
                reopened.Finish(HttpStatusCode.OK, OpenReply(reopened));
                var old = fixture.Next();
                check(old.Request.Operation == FronteraTunnelOperation.Poll && old.Lease == reopened.Nonce,
                    "only the validated Open lease is sent on Poll");
                old.Finish(HttpStatusCode.OK, Encode(new { protocol = Wire.Protocol, state = "unavailable" }));
                var first = fixture.Next();
                check(first.Request.Operation == FronteraTunnelOperation.RegistrationStatus && first.Generation == 7
                    && first.RetiredGeneration == 7 && first.PublicKey == old.PublicKey && first.Lease == old.Lease,
                    "a broker-rejected Poll retires the wire and queries the exact leased registration");

                const string rotatedBearer = "synthetic-frontera-same-device-new-credential";
                rig.State.AuthToken = rotatedBearer;
                rig.Api.SetToken(rotatedBearer);
                rig.Respond(Reply(generation: 8));
                rig.Heartbeat();
                Until(() => first.Token.IsCancellationRequested);
                first.Finish(HttpStatusCode.OK, ExpiryReply(first));
                Advance(rig, 1001);
                var second = fixture.Next();
                check(second.Request.Operation == FronteraTunnelOperation.RegistrationStatus && second.Generation == 8
                    && second.RetiredGeneration == 7 && second.Nonce != first.Nonce && second.Lease == old.Lease,
                    "a rotated bearer rejects in-flight evidence and asks about the old lease with a fresh nonce");
                second.Finish(HttpStatusCode.OK, ExpiryReply(second, nonce: first.Nonce));
                Advance(rig, 1001);
                var third = fixture.Next();
                check(third.Request.Operation == FronteraTunnelOperation.RegistrationStatus && third.Nonce != second.Nonce,
                    "a mismatched receipt cannot release the old broker epoch");
                third.Finish(HttpStatusCode.OK, ExpiryReply(third, state: "pending"));
                Advance(rig, 1001);
                var fourth = fixture.Next();
                check(fourth.Request.Operation == FronteraTunnelOperation.RegistrationStatus && fourth.Nonce != third.Nonce,
                    "a pending receipt cannot release the old broker epoch");
                fourth.Finish(HttpStatusCode.OK, ExpiryReply(fourth));
                var replacement = fixture.Next();
                check(replacement.Request.Operation == FronteraTunnelOperation.RegistrationOpen && replacement.Generation == 8
                    && replacement.PublicKey != old.PublicKey, "matching broker expiry releases one fresh key under current authority");
                replacement.Finish(HttpStatusCode.OK, OpenReply(replacement));
                var fresh = fixture.Next();
                check(fresh.Request.Operation == FronteraTunnelOperation.Poll && fresh.Lease != old.Lease,
                    "the replacement key must obtain a new lease before Poll");
                fresh.Finish(HttpStatusCode.OK, Registered);
            }
        }

        private static void Advance(Rig rig, long milliseconds)
        {
            Interlocked.Add(ref rig.Clock, milliseconds);
            rig.RunOwner.Signal();
        }

        private static void PollTimeoutNeedsProof(Action<bool, string> check)
        {
            using (var fixture = new Fixture())
            {
                var rig = fixture.Rig;
                fixture.Attach(ready: true, useProof: false);
                rig.Respond(Reply(generation: 7));
                rig.Heartbeat();
                var old = fixture.Next();
                old.Finish(HttpStatusCode.ServiceUnavailable, null);
                Advance(rig, 45_000);
                var status = fixture.Next();
                check(status.Request.Operation == FronteraTunnelOperation.RegistrationStatus && status.Lease == old.Lease
                    && status.PublicKey == old.PublicKey, "the local timeout stops polling and still requires broker expiry");
                status.Finish(HttpStatusCode.OK, ExpiryReply(status, state: "pending"));
                Advance(rig, 1_001);
                var followup = fixture.Next();
                check(followup.Request.Operation == FronteraTunnelOperation.RegistrationStatus && followup.Nonce != status.Nonce,
                    "an unreachable first poll can remain registered and must not be restarted on a timer");
                followup.Finish(HttpStatusCode.OK, ExpiryReply(followup));
                var replacement = fixture.Next();
                check(replacement.Request.Operation == FronteraTunnelOperation.Poll && replacement.Lease != old.Lease
                    && replacement.PublicKey != old.PublicKey, "the provider's expiry response releases timed-out discovery");
                replacement.Finish(HttpStatusCode.OK, Registered);
            }
        }

        private static byte[] OpenReply(Call call, string nonce = null) => Encode(new
        {
            protocol = Wire.Protocol, state = "opened", binding = Fingerprint(call.PublicKey),
            generation = call.Generation, lease = call.Nonce, nonce = nonce ?? call.Nonce,
        });

        private static byte[] ExpiryReply(Call call, string state = "expired", string nonce = null) => Encode(new
        {
            protocol = Wire.Protocol, state, binding = Fingerprint(call.PublicKey),
            generation = call.Generation, retired_generation = call.RetiredGeneration, lease = call.Lease, nonce = nonce ?? call.Nonce,
        });

        private static string Fingerprint(string key)
            => Proof.TryHex(key, 65, out var point) ? Proof.Hex(Proof.Hash(point)) : null;

        private static void ReadinessAndProof(Action<bool, string> check)
        {
            using (var fixture = new Fixture())
            {
                var rig = fixture.Rig;
                var host = fixture.Host;
                rig.Respond(Reply(generation: 7));
                rig.Heartbeat();
                check(rig.RunOwner == null && fixture.Sends == 0, "no installed foreground attachment means no polling");
                fixture.Attach();
                rig.Heartbeat();
                Until(() => Volatile.Read(ref host.TrustChecks) != 0);
                check(fixture.Sends == 0, "missing trusted helper prevents polling");
                rig.Respond(Reply());
                rig.Heartbeat();
                Thread.Sleep(200);
                int parked = Volatile.Read(ref host.TrustChecks);
                Thread.Sleep(250);
                check(parked == Volatile.Read(ref host.TrustChecks) && rig.Worker.CurrentFronteraOffer() == null,
                    "withdrawal parks an idle scheduler");
                int signals = Volatile.Read(ref host.ConsoleSignals);
                rig.Respond(Reply(generation: 7));
                rig.Heartbeat();
                Until(() => Volatile.Read(ref host.TrustChecks) > parked);
                check(Volatile.Read(ref host.ConsoleSignals) > signals && fixture.Sends == 0,
                    "the next authenticated heartbeat wakes the parked scheduler and its foreground host");
                host.Trusted = true;
                rig.RunOwner.Signal();
                Until(() => Volatile.Read(ref host.StopChecks) != 0);
                check(fixture.Sends == 0, "missing visible Stop prevents polling");
                host.Visible = true;
                rig.RunOwner.Signal();
                Until(() => Volatile.Read(ref host.CleanupChecks) != 0);
                check(fixture.Sends == 0, "missing signed cleanup prevents polling");
                host.Cleanup = true;
                rig.RunOwner.Signal();
                var old = fixture.Next();
                check(old.Request.Operation == FronteraTunnelOperation.Poll && old.Generation == 7
                    && Proof.IsSec1P256(old.PublicKey), "first poll binds the run's actual signer");
                var owner = rig.RunOwner;

                var simultaneous = new[] { Task.Run(() => rig.Heartbeat()), Task.Run(rig.QuietHeartbeat) };
                if (!Task.WaitAll(simultaneous, Limit)) throw new TimeoutException("Synthetic heartbeats did not settle");
                Interlocked.Add(ref rig.Clock, 10_001);
                var previousRead = Volatile.Read(ref host.CleanupChecks);
                rig.RunOwner.Signal();
                Until(() => Volatile.Read(ref host.CleanupChecks) > previousRead);
                check(ReferenceEquals(owner, rig.RunOwner) && fixture.Sends == 1,
                    "normal and quiet heartbeats keep one owner and at most one outstanding poll");

                host.Visible = false;
                owner.Signal();
                Until(() => old.Token.IsCancellationRequested);
                check(fixture.ProofQueries == 0, "readiness loss cancels a held poll before any broker expiry query");
                host.Visible = true;
                rig.QuietHeartbeat();
                old.Finish(HttpStatusCode.OK, Registered);
                var proof = fixture.NextProof();
                check(proof.Query.Origin == Origin && proof.Query.AgentId == 42 && proof.Query.Generation == 7
                    && proof.Query.PublicKey == old.PublicKey && proof.Query.Lease == old.Lease && fixture.Sends == 1,
                    "readiness recovery waits for expiry proof correlated to the prior key");
                var wrong = new FronteraBrokerExpiryQuery(rig.Worker.CurrentFronteraOffer(), "other-key", null);
                proof.Complete(new FronteraBrokerExpiryProof(wrong));
                Interlocked.Add(ref rig.Clock, 1001);
                owner.Signal();
                var verified = fixture.NextProof();
                check(fixture.Sends == 1 && verified.Query.PublicKey == old.PublicKey,
                    "mismatched proof cannot release the earlier broker owner");
                verified.Complete(new FronteraBrokerExpiryProof(verified.Query));
                var replacement = fixture.Next();
                check(replacement.Generation == 7 && replacement.PublicKey != old.PublicKey && fixture.Sends == 2,
                    "verified expiry permits one fresh signer after readiness returns for the same offer");
                rig.Respond(Reply());
                rig.Heartbeat();
                Until(() => replacement.Token.IsCancellationRequested);
                replacement.Finish(HttpStatusCode.OK, Registered);
                check(rig.Worker.CurrentFronteraOffer() == null, "withdrawal from the real worker cancels the replacement");
            }
        }

        private static void ExpiryOrAuthorization(Action<bool, string> check, bool reject)
        {
            using (var fixture = new Fixture())
            {
                var rig = fixture.Rig;
                fixture.Attach(ready: true, useProof: reject);
                var generation = TestGeneration();
                rig.Respond(Reply(generation: generation));
                rig.Heartbeat();
                var old = fixture.Next();
                if (reject)
                {
                    old.Finish(HttpStatusCode.Forbidden, null);
                    var proof = fixture.NextProof();
                    proof.Complete(null);
                    Interlocked.Add(ref rig.Clock, 20_000);
                    rig.QuietHeartbeat();
                    rig.RunOwner.Signal();
                    Until(() => Volatile.Read(ref fixture.Host.CleanupChecks) > 2);
                    check(fixture.Sends == 1, "authorization rejection cannot renew a discovered key without expiry evidence");
                    return;
                }
                Interlocked.Add(ref rig.Clock, FronteraTunnelOffer.LifetimeMilliseconds);
                rig.RunOwner.Signal();
                Until(() => old.Token.IsCancellationRequested);
                check(rig.Worker.CurrentFronteraOffer() == null, "exact monotonic expiry cancels discovery");
                var stopped = Task.Run(rig.Worker.Stop);
                check(stopped.Wait(Limit) && !rig.RunOwner.Completion.IsCompleted, "Worker.Stop returns while HTTP is outstanding");
                old.Finish(HttpStatusCode.OK, Launch(old.PublicKey, generation));
                check(rig.RunOwner.Completion.Wait(Limit) && fixture.Host.PresentCalls == 0 && fixture.Sends == 1,
                    "a late valid launch reply cannot reach the helper after expiry and shutdown");
            }
        }

        private static void PeerReadFailure(Action<bool, string> check)
        {
            using (var fixture = new Fixture())
            {
                fixture.Attach(ready: true, useProof: false);
                fixture.Host.FailPeer = true;
                var generation = TestGeneration();
                fixture.Rig.Respond(Reply(generation: generation));
                fixture.Rig.Heartbeat();
                var call = fixture.Next();
                call.Finish(HttpStatusCode.OK, Launch(call.PublicKey, generation));
                Until(() => Volatile.Read(ref fixture.Host.Drains) != 0);
                check(fixture.Host.PresentCalls == 1 && !fixture.Rig.RunOwner.Completion.IsFaulted,
                    "a failed peer snapshot leaves no foreground binding and allows local drain");
            }
        }

        private static long TestGeneration()
        {
            var bearer = Proof.Hex(Proof.Hash(Encoding.UTF8.GetBytes(InitialBearer)));
            var binding = Encoding.ASCII.GetBytes("milepost-frontera-generation-v1\n7\n19\n42\n" + bearer);
            return (long)(Proof.ReadUInt64(Proof.Hash(binding), 0) >> 4) + 1;
        }

        private static byte[] Launch(string publicKey, long generation)
        {
            if (!Proof.TryHex(publicKey, 65, out var sec1)) throw new InvalidOperationException("Expected a synthetic key");
            using (var challenge = new MemoryStream())
            {
                var domain = Encoding.ASCII.GetBytes("frontera-managed-device-proof-v1\0");
                challenge.Write(domain, 0, domain.Length);
                challenge.WriteByte(1);
                foreach (var field in new[] { 23L, 7L, 19L, 42L, generation })
                    for (var offset = 56; offset >= 0; offset -= 8) challenge.WriteByte((byte)(field >> offset));
                var fingerprint = Proof.Hash(sec1);
                challenge.Write(fingerprint, 0, fingerprint.Length);
                challenge.Write(new byte[47], 0, 47);
                challenge.WriteByte(1);
                return Encode(new { protocol = Wire.Protocol, state = "launch", attempt = "10000000000000000000000000000000",
                    user_id = 23, role = "admin", challenge = Proof.Hex(challenge.ToArray()) });
            }
        }

        private static byte[] Encode(object value) => Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(value));

        private static void Until(Func<bool> condition)
        {
            if (!SpinWait.SpinUntil(condition, Limit)) throw new TimeoutException("Scheduler rendezvous timed out");
        }

        private sealed class Fixture : IFronteraBrokerExpirySource, IDisposable
        {
            private readonly BlockingCollection<Call> _calls = new BlockingCollection<Call>();
            private readonly BlockingCollection<ExpiryCall> _proofs = new BlockingCollection<ExpiryCall>();
            private readonly ConcurrentBag<Call> _held = new ConcurrentBag<Call>();
            private readonly ConcurrentBag<ExpiryCall> _heldProofs = new ConcurrentBag<ExpiryCall>();
            private int _stopping;
            internal readonly Rig Rig = new Rig();
            internal readonly TestHost Host;
            internal bool ExposeOpen;
            internal int Sends => _held.Count;
            internal int ProofQueries => _heldProofs.Count;

            internal Fixture()
            {
                Host = new TestHost(() => Interlocked.Read(ref Rig.Clock));
                Rig.Hooks.FronteraBrokerExchange = Exchange;
            }

            internal void Attach(bool ready = false, bool useProof = true)
            {
                Host.Trusted = Host.Visible = Host.Cleanup = ready;
                Rig.Hooks.FronteraForeground = Host;
                Rig.Hooks.FronteraBrokerExpiry = useProof ? this : null;
            }

            private Wire.ExchangeReply Exchange(Wire.Request request, CancellationToken cancellation)
            {
                var call = new Call(request, cancellation);
                if (request.Operation == FronteraTunnelOperation.RegistrationOpen && !ExposeOpen)
                    return new Wire.ExchangeReply(HttpStatusCode.OK, OpenReply(call));
                _held.Add(call);
                _calls.Add(call);
                if (Volatile.Read(ref _stopping) != 0) return default;
                if (!call.Reply.Task.Wait(Limit)) throw new TimeoutException("The synthetic broker did not get its reply");
                return call.Reply.Task.Result;
            }

            internal Call Next() => _calls.TryTake(out var call, Limit) ? call : throw new TimeoutException("Expected broker request");

            internal ExpiryCall NextProof() => _proofs.TryTake(out var call, Limit) ? call : throw new TimeoutException("Expected expiry query");

            public async Task<FronteraBrokerExpiryProof> VerifyAsync(FronteraBrokerExpiryQuery query, CancellationToken cancellation)
            {
                var call = new ExpiryCall(query);
                _heldProofs.Add(call);
                using (cancellation.Register(() => call.Complete(null)))
                {
                    _proofs.Add(call);
                    if (Volatile.Read(ref _stopping) != 0) return null;
                    return await call.Result.Task.ConfigureAwait(false);
                }
            }

            public void Dispose()
            {
                Volatile.Write(ref _stopping, 1);
                Rig.Worker.Stop();
                foreach (var call in _held) call.Finish(HttpStatusCode.ServiceUnavailable, null);
                foreach (var proof in _heldProofs) proof.Complete(null);
                var completion = Rig.RunOwner?.Completion;
                if (completion != null && !completion.Wait(Limit)) throw new TimeoutException("Scheduler did not settle");
                _calls.Dispose();
                _proofs.Dispose();
            }
        }

        private sealed class Call
        {
            internal readonly Wire.Request Request;
            internal readonly CancellationToken Token;
            internal readonly string PublicKey;
            internal readonly long Generation;
            internal readonly string Lease, Nonce;
            internal readonly long RetiredGeneration;
            internal readonly TaskCompletionSource<Wire.ExchangeReply> Reply =
                new TaskCompletionSource<Wire.ExchangeReply>(TaskCreationOptions.RunContinuationsAsynchronously);

            internal Call(Wire.Request request, CancellationToken token)
            {
                Request = request;
                Token = token;
                if (!Wire.TryDecode(request.CopyBody(), out var fields)) throw new InvalidOperationException("Expected typed request");
                PublicKey = (string)fields["public_key"];
                Generation = (long)fields["generation"];
                Lease = fields.TryGetValue("lease", out var lease) ? (string)lease : null;
                Nonce = fields.TryGetValue("nonce", out var nonce) ? (string)nonce : null;
                RetiredGeneration = fields.TryGetValue("retired_generation", out var retired) ? (long)retired : 0;
            }

            internal void Finish(HttpStatusCode status, byte[] reply) => Reply.TrySetResult(new Wire.ExchangeReply(status, reply));
        }

        private sealed class ExpiryCall
        {
            internal readonly FronteraBrokerExpiryQuery Query;
            internal readonly TaskCompletionSource<FronteraBrokerExpiryProof> Result =
                new TaskCompletionSource<FronteraBrokerExpiryProof>(TaskCreationOptions.RunContinuationsAsynchronously);
            internal ExpiryCall(FronteraBrokerExpiryQuery query) { Query = query; }
            internal void Complete(FronteraBrokerExpiryProof proof) => Result.TrySetResult(proof);
        }

        private sealed class TestHost : IFronteraTunnelForegroundHost
        {
            private readonly Func<long> _readTime;
            internal volatile bool Trusted, Visible, Cleanup, FailPeer;
            internal int TrustChecks, StopChecks, CleanupChecks, PresentCalls, Drains;
            internal TestHost(Func<long> readTime) { _readTime = readTime; }
            internal int ConsoleSignals;
            public void SignalConsoleChange() => Interlocked.Increment(ref ConsoleSignals);
            public bool TrustedHelperInstalled { get { Interlocked.Increment(ref TrustChecks); return Trusted; } }
            public bool StopVisible { get { Interlocked.Increment(ref StopChecks); return Visible; } }
            public bool SignedCleanupSupported { get { Interlocked.Increment(ref CleanupChecks); return Cleanup; } }
            public Foreground.Peer ReadPeer()
            {
                if (FailPeer) throw new IOException("Synthetic signed helper snapshot failure");
                return default;
            }
            public Task<Foreground.Launch> PresentAsync(string attempt, long presentBy, long launchUntil, CancellationToken cancellation)
            {
                Interlocked.Increment(ref PresentCalls);
                return Task.FromResult(new Foreground.Launch(attempt, 33, 11, _readTime(), launchUntil));
            }
            public Task<byte[]> ForegroundAsync(byte[] request, CancellationToken cancellation) => Task.FromResult<byte[]>(null);
            public Task WriteStopAckAsync(byte[] response, long until, CancellationToken cancellation) => Task.CompletedTask;
            public Task<FronteraTunnelRunDrain> DrainAsync(string attempt, long until, CancellationToken cancellation)
            {
                Interlocked.Increment(ref Drains);
                return Task.FromResult(new FronteraTunnelRunDrain(true, true, true));
            }
        }
    }
}
