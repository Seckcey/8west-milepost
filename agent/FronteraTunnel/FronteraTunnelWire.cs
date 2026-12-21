using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    internal enum FronteraTunnelOperation { Poll, Prove, RegisterHost, ChallengeMedia, RenewMedia, RegistrationOpen, RegistrationStatus, ConsoleLocked }
    internal enum FronteraTunnelRetirement { None, OfferLost, AuthorizationRejected, SigningFailed, ProofCapacityExhausted, Disposed, RegistrationLost }

    // What a PC says about its Windows screen with each poll, and under which number a new session may begin.
    internal readonly struct FronteraConsoleReport
    {
        internal const string Starting = "starting", Active = "active", Cleanup = "cleanup", Unverified = "unverified";
        internal readonly string State;
        internal readonly string Attempt; // The session that is starting or has begun. In every other state there is none to name.
        internal readonly long Revision, Sequence;

        internal FronteraConsoleReport(string state, long revision, long sequence = 0, string attempt = null)
        {
            State = state;
            Revision = revision;
            Sequence = sequence;
            Attempt = attempt;
        }

        internal bool Admits => State == "prelogon" || State == "locked" || State == "desktop"; // An open desktop that may not be shown is "ordinary".
        internal bool Same(FronteraConsoleReport other) => State == other.State && Revision == other.Revision && Attempt == other.Attempt;
        internal bool Valid => IsState(State) && Revision > 0 && Sequence > 0
            && (State == Starting || State == Active ? FronteraTunnelProof.TryHex(Attempt, 16, out var bytes) && FronteraTunnelProof.Nonzero(bytes) : Attempt == null);

        internal static bool IsState(string state)
        {
            switch (state)
            {
                case "checking": case "paused": case "prelogon": case "locked": case "desktop": case "ordinary": case "unverified": case "remote":
                case "multiple": case "unsupported": case "starting": case "active": case "cleanup": case "unavailable": return true;
                default: return false;
            }
        }
    }

    internal sealed class FronteraTunnelWire
    {
        // Sessions that follow the Windows screen. Everything without this word is the older kind.
        internal const string ConsolePayload = FronteraConsoleContract.Payload;
        internal const string Protocol = "frontera-staff-tunnel-v2";
        internal const string HostOrigin = "https://frontera-host.invalid";
        internal const string DevicePath = "/api/frontera-v2.php";
        internal const int MaxBytes = 4096;
        private const int RequestMilliseconds = 5000, RenewalMilliseconds = 12_000;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly Regex DnsLabel = new Regex(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z",
            RegexOptions.CultureInvariant);
        private static readonly Regex TopLevel = new Regex(@"\A[a-z]{2,63}\z", RegexOptions.CultureInvariant);
        private static readonly Regex JsonMediaType = new Regex(@"\Aapplication/json(?:\s*;\s*charset\s*=\s*(?:utf-8|""utf-8""))?\z",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

        internal FronteraTunnelOffer Offer { get; }
        internal long ElapsedMilliseconds => _elapsedMilliseconds();
        internal FronteraTunnelRetirement Retirement => (FronteraTunnelRetirement)Volatile.Read(ref _retirement);
        private readonly Func<FronteraTunnelOffer> _latestOffer;
        private readonly Func<long> _elapsedMilliseconds;
        private string _publicKey;
        private string _registrationLease;
        internal string RegistrationLease => Volatile.Read(ref _registrationLease);
        private int _retirement;
        private int _activeRequests;
        private int _proofDisposed;
        private int _replacementCreated;

        internal FronteraTunnelWire(FronteraTunnelOffer offer, Func<FronteraTunnelOffer> latestOffer,
            Func<long> elapsedMilliseconds)
        {
            Offer = offer ?? throw new ArgumentNullException(nameof(offer));
            _latestOffer = latestOffer ?? throw new ArgumentNullException(nameof(latestOffer));
            _elapsedMilliseconds = elapsedMilliseconds ?? throw new ArgumentNullException(nameof(elapsedMilliseconds));
        }

        // How long one request may take. The renewal of a session that follows the Windows screen has to survive a line that is silent
        // for a few seconds. Everything else is asked again soon, or is not worth waiting for.
        internal int Patience(FronteraTunnelOperation operation)
            => Offer.Console && (operation == FronteraTunnelOperation.ChallengeMedia || operation == FronteraTunnelOperation.RenewMedia)
                ? RenewalMilliseconds : RequestMilliseconds;

        internal bool IsCurrent()
        {
            if (Retirement != FronteraTunnelRetirement.None) return false;
            if (!Offer.IsCurrent(_latestOffer(), _elapsedMilliseconds())) Retire(FronteraTunnelRetirement.OfferLost);
            return Retirement == FronteraTunnelRetirement.None;
        }

        internal void Retire(FronteraTunnelRetirement reason)
            => Interlocked.CompareExchange(ref _retirement, (int)reason, (int)FronteraTunnelRetirement.None);

        internal void ProofDisposed()
        {
            Retire(FronteraTunnelRetirement.Disposed);
            Volatile.Write(ref _proofDisposed, 1);
        }

        // The owner establishes that the gateway's previous key registration expired after polling stopped.
        // The local offer lifetime alone cannot establish when the broker last processed a request.
        internal bool TryCreateReplacement(bool priorBrokerRegistrationExpired, out FronteraTunnelWire replacement)
        {
            replacement = null;
            if (!priorBrokerRegistrationExpired || Retirement != FronteraTunnelRetirement.ProofCapacityExhausted
                || Volatile.Read(ref _proofDisposed) == 0 || Volatile.Read(ref _activeRequests) != 0) return false;
            var latest = _latestOffer();
            if (!Offer.IsCurrent(latest, _elapsedMilliseconds())
                || Interlocked.CompareExchange(ref _replacementCreated, 1, 0) != 0) return false;
            replacement = new FronteraTunnelWire(latest, _latestOffer, _elapsedMilliseconds);
            return true;
        }

        internal void BindPublicKey(string key)
        {
            if (!IsCurrent() || Interlocked.CompareExchange(ref _publicKey, key, null) != null)
                throw new InvalidOperationException("A current offer can bind only one signing key.");
        }

        internal sealed class Request
        {
            private readonly FronteraTunnelWire _owner;
            private readonly byte[] _body;
            internal readonly string Nonce, PublicKey, Lease;
            internal bool TimeRefused { get; set; }
            internal readonly FronteraConsoleReport? Report; // Only of a poll for sessions that follow the Windows screen.

            private Request(FronteraTunnelWire owner, FronteraTunnelOperation operation, byte[] body,
                string nonce, string publicKey, string lease, FronteraConsoleReport? report = null)
            {
                Report = report;
                _owner = owner;
                Operation = operation;
                _body = body;
                Nonce = nonce;
                PublicKey = publicKey;
                Lease = lease;
            }

            internal FronteraTunnelOperation Operation { get; }
            internal bool BelongsTo(FronteraTunnelWire wire) => ReferenceEquals(_owner, wire);
            internal int Length => _body.Length;
            internal void WriteTo(Stream stream) => stream.Write(_body, 0, _body.Length);
            internal byte[] CopyBody() => (byte[])_body.Clone();

            // One-way advisory. No signing key, registration, command, or user identity.
            internal static Request Locked(FronteraTunnelOffer offer)
                => new Request(null, FronteraTunnelOperation.ConsoleLocked, Utf8.GetBytes(
                    "{\"protocol\":\"" + Protocol + "\",\"op\":\"console_locked\",\"generation\":"
                    + offer.Generation.ToString(CultureInfo.InvariantCulture) + "}"), null, null, null);

            internal static Request Prepare(FronteraTunnelWire wire, FronteraTunnelOperation operation,
                string attempt, string session, string signature, string kx, string sign, string nonce,
                FronteraConsoleReport? report = null)
            {
                var key = Volatile.Read(ref wire._publicKey);
                var lease = operation == FronteraTunnelOperation.Poll ? wire.RegistrationLease : null;
                return TryEncode(operation, wire.Offer.Generation, key, out var body, attempt, session, signature,
                    kx, sign, lease, nonce, candidate: wire.Offer.Candidate, report: report)
                    ? new Request(wire, operation, body, nonce, key, lease, report) : null;
            }

            internal static Request PrepareStatus(FronteraTunnelWire wire, FronteraTunnelOffer current)
            {
                var key = Volatile.Read(ref wire._publicKey);
                var lease = wire.RegistrationLease;
                var nonce = NewRegistrationNonce();
                const FronteraTunnelOperation operation = FronteraTunnelOperation.RegistrationStatus;
                return TryEncode(operation, current.Generation, key, out var body,
                    lease: lease, nonce: nonce, retiredGeneration: wire.Offer.Generation)
                    ? new Request(wire, operation, body, nonce, key, lease) : null;
            }
        }

        internal readonly struct ExchangeReply
        {
            internal ExchangeReply(HttpStatusCode status, byte[] body, string relayTime = null) { Status = status; Body = body; RelayTime = relayTime; }
            internal string RelayTime { get; }
            internal HttpStatusCode Status { get; }
            internal byte[] Body { get; }
        }

        internal Request Prepare(FronteraTunnelOperation operation, string attempt = null, string session = null,
            string signature = null, string kx = null, string sign = null, string nonce = null, FronteraConsoleReport? report = null)
            => Request.Prepare(this, operation, attempt, session, signature, kx, sign, nonce, report);

        internal static string NewRegistrationNonce()
        {
            var data = new byte[32];
            using (var random = RandomNumberGenerator.Create())
                do { random.GetBytes(data); } while (!FronteraTunnelProof.Nonzero(data));
            return FronteraTunnelProof.Hex(data);
        }

        internal bool TryAcceptRegistrationOpen(Request request, byte[] bytes)
        {
            if (request?.BelongsTo(this) != true || request.Operation != FronteraTunnelOperation.RegistrationOpen
                || !IsCurrent() || !TryReadResponse(request.Operation, bytes, out var reply, Offer.Console)
                || !MatchesRegistrationReply(request, Offer.Generation, reply)
                || (Offer.Console && !Equals(reply["candidate_sha256"], Offer.Candidate))) return false;
            var lease = (string)reply["lease"];
            var prior = Interlocked.CompareExchange(ref _registrationLease, lease, null);
            return prior == null || prior == lease;
        }

        internal bool VerifyRegistrationExpiry(FronteraTunnelOffer authority, Func<FronteraTunnelOffer> current,
            CancellationToken cancellation, Func<Request, CancellationToken, ExchangeReply> exchange)
        {
            if (authority == null || authority.AgentId != Offer.AgentId || authority.Origin != Offer.Origin
                || Retirement == FronteraTunnelRetirement.None) return false;
            var command = Request.PrepareStatus(this, authority);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            bool Open() => !cancellation.IsCancellationRequested && clock.ElapsedMilliseconds < RequestMilliseconds
                && authority.IsCurrent(current(), ElapsedMilliseconds);
            if (command == null || !Open()) return false;
            var received = exchange != null ? exchange(command, cancellation)
                : Send(command, authority, RequestMilliseconds, cancellation, Open, null);
            return received.Status == HttpStatusCode.OK && Open()
                && TryReadResponse(command.Operation, received.Body, out var parsed)
                && Equals(parsed["state"], "expired") && MatchesRegistrationReply(command, authority.Generation, parsed)
                && Equals(parsed["retired_generation"], Offer.Generation) && Equals(parsed["lease"], command.Lease)
                && Open();
        }

        private static bool MatchesRegistrationReply(Request request, long generation, Dictionary<string, object> parsed)
            => Equals(parsed["generation"], generation) && Equals(parsed["nonce"], request.Nonce)
                && FronteraTunnelProof.TryHex(request.PublicKey, 65, out var key)
                && Equals(parsed["binding"], FronteraTunnelProof.Hex(FronteraTunnelProof.Hash(key)));

        internal bool TryPost(FronteraTunnelOperation operation, CancellationToken cancellation,
            out Dictionary<string, object> reply, string attempt = null, string session = null,
            string signature = null, string kx = null, string sign = null)
            => TryPost(Prepare(operation, attempt, session, signature, kx, sign), cancellation, out _, out reply);

        internal bool TryPost(Request command, CancellationToken cancellation, out byte[] body,
            out Dictionary<string, object> reply, Action dispatched = null,
            Func<Request, CancellationToken, ExchangeReply> exchange = null,
            Func<long, string, long, bool> acceptTime = null)
        {
            body = null;
            reply = null;
            Interlocked.Increment(ref _activeRequests);
            try
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                var patience = command == null ? 0 : Patience(command.Operation);
                bool Open() => !cancellation.IsCancellationRequested && clock.ElapsedMilliseconds < patience && IsCurrent();
                if (command?.BelongsTo(this) != true || command.Operation == FronteraTunnelOperation.RegistrationStatus
                    || !Open()) return false;
                var sent = ElapsedMilliseconds;
                ExchangeReply received;
                if (exchange != null)
                {
                    dispatched?.Invoke();
                    received = exchange(command, cancellation);
                }
                else received = Send(command, Offer, patience, cancellation, Open, dispatched);
                if (received.Status == HttpStatusCode.Unauthorized || received.Status == HttpStatusCode.Forbidden)
                    Retire(FronteraTunnelRetirement.AuthorizationRejected);
                if (received.Status != HttpStatusCode.OK || !Open()
                    || !TryReadResponse(command.Operation, received.Body, out var parsed, Offer.Console, Offer.Fleet) || !Open()) return false;
                if (Offer.Console && acceptTime != null && command.Operation == FronteraTunnelOperation.Poll
                    && Equals(parsed["state"], "launch"))
                {
                    // Authenticate the matching reply before using either time bound.
                    if (!(command.Report is FronteraConsoleReport said) || !Equals(parsed["report_seq"], said.Sequence)
                        || !Equals(parsed["admission_revision"], said.Revision)
                        || !(((Dictionary<string, object>)parsed["support"])["valid_from"] is long from)) return false;
                    // An echo during preparation or media cannot move this run's deadlines.
                    command.TimeRefused = said.Admits && !acceptTime(sent, received.RelayTime, from);
                    if (command.TimeRefused || !Open()) return false;
                }
                body = received.Body;
                reply = parsed;
                return true;
            }
            finally { Interlocked.Decrement(ref _activeRequests); }
        }

        internal static void ReportLocked(FronteraTunnelOffer authority, CancellationToken cancellation, Func<bool> current)
        {
            if (!cancellation.IsCancellationRequested && current())
                Send(Request.Locked(authority), authority, RequestMilliseconds, cancellation,
                    () => !cancellation.IsCancellationRequested && current(), null);
        }

        private static ExchangeReply Send(Request command, FronteraTunnelOffer authority, int patience, CancellationToken cancellation,
            Func<bool> open, Action dispatched)
        {
            var request = (HttpWebRequest)WebRequest.Create(authority.Origin + DevicePath);
            // Keep a slow diagnostic out of the .NET Framework connection group
            // shared by normal heartbeats, media renewals and Stop.
            if (command.Operation == FronteraTunnelOperation.ConsoleLocked)
                request.ConnectionGroupName = "FronteraConsoleStatus";
            request.Method = "POST";
            request.ContentType = "application/json";
            request.Accept = "application/json";
            request.AllowAutoRedirect = false;
            request.AllowWriteStreamBuffering = false;
            request.AutomaticDecompression = DecompressionMethods.None;
            request.KeepAlive = false;
            request.Pipelined = false;
            request.ContentLength = command.Length;
            request.Timeout = patience;
            request.ReadWriteTimeout = patience;
            request.MaximumResponseHeadersLength = 8;
            if (command.Operation == FronteraTunnelOperation.Poll) request.Headers["X-Frontera-Support"] = "v1";
            if (!authority.TryAuthorize(request)) return default;

            using (cancellation.Register(() => Abort(request)))
            using (var timeout = new Timer(_ => Abort(request), null, patience, Timeout.Infinite))
            {
                try
                {
                    if (!open()) return default;
                    using (var stream = request.GetRequestStream())
                    {
                        if (!open()) return default;
                        dispatched?.Invoke();
                        command.WriteTo(stream);
                    }

                    if (!open()) return default;
                    using (var response = (HttpWebResponse)request.GetResponse())
                    {
                        if (!open() || response.StatusCode != HttpStatusCode.OK || response.ResponseUri != request.RequestUri
                            || !ValidResponseHeaders(response.ContentType, response.ContentEncoding, response.ContentLength))
                            return default;

                        using (var stream = response.GetResponseStream())
                        {
                            return TryReadBody(stream, response.ContentLength, open, out var bytes)
                                ? new ExchangeReply(response.StatusCode, bytes, response.Headers["X-Frontera-Time-Ms"]) : default;
                        }
                    }
                }
                catch (WebException ex)
                {
                    using (var response = ex.Response as HttpWebResponse)
                        return response == null ? default : new ExchangeReply(response.StatusCode, null);
                }
                catch (IOException) { return default; }
                finally { Abort(request); }
            }
        }

        private static void Abort(HttpWebRequest request)
        {
            try { request.Abort(); }
            catch (ObjectDisposedException) { }
        }

        internal static bool ValidResponseHeaders(string contentType, string contentEncoding, long contentLength)
            => contentType != null && JsonMediaType.IsMatch(contentType) && string.IsNullOrEmpty(contentEncoding)
                && contentLength >= -1 && contentLength <= MaxBytes;

        internal static bool TryReadBody(Stream stream, long contentLength, Func<bool> open, out byte[] body)
        {
            body = null;
            if (stream == null || contentLength < -1 || contentLength > MaxBytes) return false;
            var buffer = new byte[MaxBytes + 1];
            var length = 0;
            while (length <= MaxBytes && open())
            {
                var count = stream.Read(buffer, length, buffer.Length - length);
                if (count == 0)
                {
                    if (!open() || (contentLength >= 0 && contentLength != length)) return false;
                    body = new byte[length];
                    Buffer.BlockCopy(buffer, 0, body, 0, length);
                    return true;
                }
                length += count;
            }
            return false;
        }

        internal static bool TryEncode(FronteraTunnelOperation operation, long generation, string publicKey,
            out byte[] body, string attempt = null, string session = null, string signature = null,
            string kx = null, string sign = null, string lease = null, string nonce = null, long? retiredGeneration = null,
            string candidate = null, FronteraConsoleReport? report = null)
        {
            body = null;
            if (generation < 1 || generation > FronteraTunnelOffer.MaxGeneration
                || !FronteraTunnelProof.IsSec1P256(publicKey)) return false;

            string op;
            switch (operation)
            {
                case FronteraTunnelOperation.Poll: op = "poll"; break;
                case FronteraTunnelOperation.Prove: op = "prove"; break;
                case FronteraTunnelOperation.RegisterHost: op = "register_host"; break;
                case FronteraTunnelOperation.ChallengeMedia: op = "challenge_media"; break;
                case FronteraTunnelOperation.RenewMedia: op = "renew_media"; break;
                case FronteraTunnelOperation.RegistrationOpen: op = "registration_open"; break;
                case FronteraTunnelOperation.RegistrationStatus: op = "registration_status"; break;
                default: return false;
            }

            var open = operation == FronteraTunnelOperation.RegistrationOpen;
            var status = operation == FronteraTunnelOperation.RegistrationStatus;
            var scopedAttempt = operation != FronteraTunnelOperation.Poll && !open && !status;
            if ((attempt != null) != scopedAttempt
                || (session != null) != (scopedAttempt && operation != FronteraTunnelOperation.Prove)
                || (signature != null) != (operation == FronteraTunnelOperation.Prove
                    || operation == FronteraTunnelOperation.RegisterHost || operation == FronteraTunnelOperation.RenewMedia)
                || (kx != null) != (operation == FronteraTunnelOperation.RegisterHost)
                || (sign != null) != (operation == FronteraTunnelOperation.RegisterHost)
                || (lease != null) != (operation == FronteraTunnelOperation.Poll || status)
                || (nonce != null) != (open || status) || retiredGeneration.HasValue != status
                || report.HasValue != (candidate != null && operation == FronteraTunnelOperation.Poll)) return false;

            var fields = new Dictionary<string, object>
            {
                ["protocol"] = Protocol, ["op"] = op, ["generation"] = generation, ["public_key"] = publicKey,
            };
            if (lease != null)
            {
                if (!IsRegistrationHex(lease)) return false;
                fields.Add("lease", lease);
            }
            if (nonce != null)
            {
                if (!IsRegistrationHex(nonce)) return false;
                fields.Add("nonce", nonce);
            }
            if (retiredGeneration.HasValue)
            {
                if (retiredGeneration < 1 || retiredGeneration > FronteraTunnelOffer.MaxGeneration) return false;
                fields.Add("retired_generation", retiredGeneration.Value);
            }
            if (attempt != null)
            {
                if (!FronteraTunnelProof.TryHex(attempt, 16, out var bytes) || !FronteraTunnelProof.Nonzero(bytes)) return false;
                fields.Add("attempt", attempt);
            }
            if (session != null)
            {
                if (!TryBase64Url(session, 16, out _)) return false;
                fields.Add("session", session);
            }
            if (kx != null)
            {
                if (!Distinct32(kx, sign)) return false;
                fields.Add("kx", kx);
                fields.Add("sign", sign);
            }
            if (signature != null)
            {
                if (!FronteraTunnelProof.TryHex(signature, 64, out var rawSignature)
                    || !FronteraTunnelProof.Nonzero(rawSignature)) return false;
                fields.Add("signature", signature);
            }
            if (candidate != null && !status) // Cleaning up means the same for both kinds.
            {
                if (!IsDigest(candidate)) return false;
                fields.Add("payload", ConsolePayload);
                if (open) fields.Add("candidate_sha256", candidate);
            }
            if (report is FronteraConsoleReport said)
            {
                if (!said.Valid) return false;
                fields.Add("console_state", said.State);
                fields.Add("admission_revision", said.Revision);
                fields.Add("report_seq", said.Sequence);
                if (said.Attempt != null) fields.Add("attempt", said.Attempt);
            }

            body = Utf8.GetBytes(new JavaScriptSerializer { MaxJsonLength = MaxBytes }.Serialize(fields));
            return true;
        }

        internal static bool TryDecode(byte[] bytes, out Dictionary<string, object> value)
        {
            value = null;
            if (bytes == null || bytes.Length <= 1 || bytes.Length > MaxBytes) return false;
            try
            {
                var reader = new JsonObjectReader(Utf8.GetString(bytes));
                var parsed = reader.ReadObject(1);
                if (!reader.AtEnd) return false;
                value = parsed;
                return true;
            }
            catch (DecoderFallbackException) { return false; }
            catch (EncoderFallbackException) { return false; }
            catch (FormatException) { return false; }
        }

        /// <param name="console">Asked for with the payload above. Then the answer has to say so as well, and otherwise it must not.</param>
        internal static bool TryReadResponse(FronteraTunnelOperation operation, byte[] bytes,
            out Dictionary<string, object> reply, bool console = false, bool fleet = false)
        {
            reply = null;
            if (!TryDecode(bytes, out var parsed) || !(console ? AcceptsConsole(operation, parsed, fleet) : Accepts(operation, parsed))) return false;
            reply = parsed;
            return true;
        }

        private static bool Accepts(FronteraTunnelOperation operation, Dictionary<string, object> reply)
        {
            switch (operation)
            {
                case FronteraTunnelOperation.Poll:
                    return HasState(reply, "registered", "protocol", "state")
                        || HasState(reply, "unavailable", "protocol", "state")
                        || IsLaunch(reply);
                case FronteraTunnelOperation.RegistrationOpen:
                    return HasState(reply, "opened", "protocol", "state", "binding", "nonce", "generation", "lease")
                        && ValidRegistrationReply(reply);
                case FronteraTunnelOperation.RegistrationStatus:
                    return Exact(reply, "protocol", "state", "binding", "nonce", "generation", "lease", "retired_generation")
                        && Equals(reply["protocol"], Protocol) && (Equals(reply["state"], "pending") || Equals(reply["state"], "expired"))
                        && ValidRegistrationReply(reply) && IsGeneration(reply["retired_generation"]);
                case FronteraTunnelOperation.Prove:
                    return HasState(reply, "register_required", "protocol", "state", "attempt", "session", "registration");
                case FronteraTunnelOperation.RegisterHost:
                    return HasState(reply, "connected", "protocol", "state", "bootstrap");
                case FronteraTunnelOperation.ChallengeMedia:
                    return HasState(reply, "renewal", "protocol", "state", "challenge");
                case FronteraTunnelOperation.RenewMedia:
                    return HasState(reply, "renewed", "protocol", "state");
                default:
                    return false;
            }
        }

        // The answers that are different for a session that follows the Windows screen. What is inside a registration or a bootstrap is
        // checked where that is read.
        private static bool AcceptsConsole(FronteraTunnelOperation operation, Dictionary<string, object> reply, bool fleet)
        {
            switch (operation)
            {
                case FronteraTunnelOperation.Poll:
                    if (HasState(reply, "unavailable", "protocol", "state")) return true;
                    return (HasState(reply, "registered", "protocol", "state", "payload", "admission_revision", "report_seq")
                        || (fleet && HasState(reply, "registered", "protocol", "state", "payload", "admission_revision", "report_seq", "wake_pending")
                            && reply["wake_pending"] is bool)
                        || IsConsoleLaunch(reply))
                        && Equals(reply["payload"], ConsolePayload) && reply["admission_revision"] is long revision && revision > 0
                        && reply["report_seq"] is long sequence && sequence > 0;
                case FronteraTunnelOperation.RegistrationOpen:
                    return HasState(reply, "opened", "protocol", "state", "binding", "nonce", "generation", "lease", "payload", "candidate_sha256")
                        && ValidRegistrationReply(reply) && Equals(reply["payload"], ConsolePayload) && IsDigest(reply["candidate_sha256"] as string);
                default:
                    return Accepts(operation, reply);
            }
        }

        private static bool ValidRegistrationReply(Dictionary<string, object> reply)
            => IsGeneration(reply["generation"]) && IsRegistrationHex(reply["lease"] as string)
                && IsRegistrationHex(reply["nonce"] as string) && IsRegistrationHex(reply["binding"] as string);

        internal static bool IsLaunch(Dictionary<string, object> reply)
            => HasState(reply, "launch", "protocol", "state", "attempt", "user_id", "role", "challenge")
                || (HasState(reply, "launch", "protocol", "state", "attempt", "user_id", "role", "challenge", "support")
                    && reply["support"] is Dictionary<string, object> support
                    && Exact(support, "scope", "enrollment_generation", "reference_hash", "valid_from", "expires_at", "binding"));

        // Always with the approval that was given in advance.
        internal static bool IsConsoleLaunch(Dictionary<string, object> reply)
            => HasState(reply, "launch", "protocol", "state", "attempt", "user_id", "role", "challenge", "support", "payload", "admission_revision", "report_seq")
                && Equals(reply["payload"], ConsolePayload) && reply["support"] is Dictionary<string, object> support
                && (Exact(support, "scope", "enrollment_generation", "reference_hash", "valid_from", "expires_at", "binding", "payload", "candidate_sha256")
                    || Exact(support, "scope", "enrollment_generation", "reference_hash", "valid_from", "expires_at", "binding", "payload", "candidate_sha256",
                        "fleet_policy", "fleet_revisions"));

        internal static bool IsDigest(string value) => IsRegistrationHex(value);

        private static bool IsGeneration(object value)
            => value is long generation && generation > 0 && generation <= FronteraTunnelOffer.MaxGeneration;

        private static bool IsRegistrationHex(string value)
            => FronteraTunnelProof.TryHex(value, 32, out var bytes) && FronteraTunnelProof.Nonzero(bytes);

        internal static bool Exact(IDictionary<string, object> value, params string[] fields)
        {
            if (value.Count != fields.Length) return false;
            foreach (var field in value.Keys)
                if (Array.IndexOf(fields, field) < 0) return false;
            return true;
        }

        internal static bool HasState(Dictionary<string, object> value, string state, params string[] fields)
            => Exact(value, fields) && Equals(value["protocol"], Protocol) && Equals(value["state"], state);

        internal static bool Distinct32(string first, string second)
            => first != second && TryBase64Url(first, 32, out _) && TryBase64Url(second, 32, out _);

        internal static bool TryBase64Url(string value, int size, out byte[] bytes)
        {
            bytes = null;
            if (value == null || value.Length != (size * 8 + 5) / 6) return false;
            var padded = value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4);
            try
            {
                var decoded = Convert.FromBase64String(padded);
                if (decoded.Length != size || Base64Url(decoded) != value || !FronteraTunnelProof.Nonzero(decoded)) return false;
                bytes = decoded;
                return true;
            }
            catch (FormatException) { return false; }
        }

        internal static string Base64Url(byte[] bytes)
            => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        // PHP's profile supports lowercase DNS, or 127.0.0.1 with an explicit unprivileged test port.
        internal static bool TryEndpoint(string value, string prefix, out string host, out int port)
        {
            host = null;
            port = 443;
            if (value == null || value.Length > prefix.Length + 259 || !value.StartsWith(prefix, StringComparison.Ordinal))
                return false;
            var authority = value.Substring(prefix.Length).Split(':');
            if (authority.Length > 2) return false;
            if (authority.Length == 2)
            {
                var digits = authority[1];
                if (digits.Length == 0 || digits.Length > 5 || digits[0] == '0') return false;
                foreach (var digit in digits)
                    if (digit < '0' || digit > '9') return false;
                if (!int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out port)
                    || port <= 0 || port == 443 || port > 65535) return false;
            }

            host = authority[0];
            if (host == "127.0.0.1") return authority.Length == 2 && port >= 1024;
            var names = host.Split('.');
            if (host.Length > 253 || names.Length < 2 || !TopLevel.IsMatch(names[names.Length - 1])
                || names[names.Length - 1] == "invalid" || names[names.Length - 1] == "localhost") return false;
            foreach (var name in names)
                if (!DnsLabel.IsMatch(name) || name.StartsWith("xn--", StringComparison.Ordinal)) return false;
            return true;
        }

        // This endpoint accepts JSON objects, strings, booleans, null and int64 numbers. Detect
        // duplicate decoded names before adding them to a dictionary, including escaped aliases.
        private sealed class JsonObjectReader
        {
            private readonly string _text;
            private int _position;

            internal JsonObjectReader(string text) { _text = text; }
            private char Peek => _position < _text.Length ? _text[_position] : '\0';
            internal bool AtEnd { get { SkipWhitespace(); return _position == _text.Length; } }

            internal Dictionary<string, object> ReadObject(int level)
            {
                if (level >= 8) throw new FormatException();
                SkipWhitespace();
                Require('{');
                var value = new Dictionary<string, object>(StringComparer.Ordinal);
                SkipWhitespace();
                if (Take('}')) return value;
                do
                {
                    SkipWhitespace();
                    var member = ReadString();
                    if (member.IndexOf('\0') >= 0 || value.ContainsKey(member)) throw new FormatException();
                    SkipWhitespace();
                    Require(':');
                    SkipWhitespace();
                    value.Add(member, member == "fleet_revisions" && Peek == '[' ? ReadRevisions() : ReadValue(level));
                    SkipWhitespace();
                } while (Take(','));
                Require('}');
                return value;
            }

            // The only array in this protocol is the ordered global, client and PC revision triple.
            private long[] ReadRevisions()
            {
                Require('[');
                var revisions = new long[3];
                for (int i = 0; i < revisions.Length; i++)
                {
                    if (i != 0) Require(',');
                    SkipWhitespace();
                    if (Peek == '-') throw new FormatException();
                    revisions[i] = ReadInteger();
                    SkipWhitespace();
                }
                Require(']');
                return revisions;
            }

            private object ReadValue(int level)
            {
                SkipWhitespace();
                switch (Peek)
                {
                    case '{': return ReadObject(level + 1);
                    case '"': return ReadString();
                    case 't': Literal("true"); return true;
                    case 'f': Literal("false"); return false;
                    case 'n': Literal("null"); return null;
                    default: return ReadInteger();
                }
            }

            private long ReadInteger()
            {
                var start = _position;
                Take('-');
                if (!Take('0'))
                {
                    if (Peek < '1' || Peek > '9') throw new FormatException();
                    while (Peek >= '0' && Peek <= '9') _position++;
                }
                if (!long.TryParse(_text.Substring(start, _position - start), NumberStyles.AllowLeadingSign,
                    CultureInfo.InvariantCulture, out var value)) throw new FormatException();
                return value;
            }

            private string ReadString()
            {
                Require('"');
                var value = new StringBuilder();
                while (!Take('"'))
                {
                    var next = Peek;
                    if (next < ' ') throw new FormatException();
                    _position++;
                    if (next == '\\') next = ReadEscape();
                    value.Append(next);
                }
                var text = value.ToString();
                Utf8.GetByteCount(text); // Escaped surrogate pairs must also form valid Unicode.
                return text;
            }

            private char ReadEscape()
            {
                var next = Peek;
                _position++;
                switch (next)
                {
                    case '"': case '\\': case '/': return next;
                    case 'b': return '\b';
                    case 'f': return '\f';
                    case 'n': return '\n';
                    case 'r': return '\r';
                    case 't': return '\t';
                    case 'u':
                        var codepoint = 0;
                        for (var i = 0; i < 4; i++)
                        {
                            var digit = Peek;
                            var nibble = digit >= '0' && digit <= '9' ? digit - '0'
                                : digit >= 'a' && digit <= 'f' ? digit - 'a' + 10
                                : digit >= 'A' && digit <= 'F' ? digit - 'A' + 10 : -1;
                            if (nibble < 0) throw new FormatException();
                            codepoint = (codepoint << 4) | nibble;
                            _position++;
                        }
                        return (char)codepoint;
                    default: throw new FormatException();
                }
            }

            private void Literal(string value)
            {
                foreach (var c in value) Require(c);
            }

            private void SkipWhitespace()
            {
                while (Peek == ' ' || Peek == '\t' || Peek == '\r' || Peek == '\n') _position++;
            }

            private bool Take(char c)
            {
                if (Peek != c) return false;
                _position++;
                return true;
            }

            private void Require(char c)
            {
                if (!Take(c)) throw new FormatException();
            }
        }
    }
}
