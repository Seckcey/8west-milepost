using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    internal enum FronteraTunnelOperation { Poll, Prove, RegisterHost, ChallengeMedia, RenewMedia }
    internal enum FronteraTunnelRetirement { None, OfferLost, AuthorizationRejected, SigningFailed, ProofCapacityExhausted, Disposed }

    internal sealed class FronteraTunnelWire
    {
        internal const string Protocol = "frontera-staff-tunnel-v2";
        internal const string HostOrigin = "https://frontera-host.invalid";
        internal const string DevicePath = "/api/frontera-v2.php";
        internal const int MaxBytes = 4096;
        private const int RequestMilliseconds = 5000;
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

            private Request(FronteraTunnelWire owner, FronteraTunnelOperation operation, byte[] body)
            {
                _owner = owner;
                Operation = operation;
                _body = body;
            }

            internal FronteraTunnelOperation Operation { get; }
            internal bool BelongsTo(FronteraTunnelWire wire) => ReferenceEquals(_owner, wire);
            internal int Length => _body.Length;
            internal void WriteTo(Stream stream) => stream.Write(_body, 0, _body.Length);
            internal byte[] CopyBody() => (byte[])_body.Clone();

            internal static Request Prepare(FronteraTunnelWire wire, FronteraTunnelOperation operation,
                string attempt, string session, string signature, string kx, string sign)
                => TryEncode(operation, wire.Offer.Generation, Volatile.Read(ref wire._publicKey),
                    out var body, attempt, session, signature, kx, sign) ? new Request(wire, operation, body) : null;
        }

        internal readonly struct ExchangeReply
        {
            internal ExchangeReply(HttpStatusCode status, byte[] body) { Status = status; Body = body; }
            internal HttpStatusCode Status { get; }
            internal byte[] Body { get; }
        }

        internal Request Prepare(FronteraTunnelOperation operation, string attempt = null, string session = null,
            string signature = null, string kx = null, string sign = null)
            => Request.Prepare(this, operation, attempt, session, signature, kx, sign);

        internal bool TryPost(FronteraTunnelOperation operation, CancellationToken cancellation,
            out Dictionary<string, object> reply, string attempt = null, string session = null,
            string signature = null, string kx = null, string sign = null)
            => TryPost(Prepare(operation, attempt, session, signature, kx, sign), cancellation, out _, out reply);

        internal bool TryPost(Request command, CancellationToken cancellation, out byte[] body,
            out Dictionary<string, object> reply, Action dispatched = null,
            Func<Request, CancellationToken, ExchangeReply> exchange = null)
        {
            body = null;
            reply = null;
            Interlocked.Increment(ref _activeRequests);
            try
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                bool Open() => !cancellation.IsCancellationRequested && clock.ElapsedMilliseconds < RequestMilliseconds && IsCurrent();
                if (command?.BelongsTo(this) != true || !Open()) return false;
                dispatched?.Invoke();
                var received = exchange != null ? exchange(command, cancellation) : Send(command, cancellation, Open);
                if (received.Status == HttpStatusCode.Unauthorized || received.Status == HttpStatusCode.Forbidden)
                    Retire(FronteraTunnelRetirement.AuthorizationRejected);
                if (received.Status != HttpStatusCode.OK || !Open()
                    || !TryReadResponse(command.Operation, received.Body, out var parsed) || !Open()) return false;
                body = received.Body;
                reply = parsed;
                return true;
            }
            finally { Interlocked.Decrement(ref _activeRequests); }
        }

        private ExchangeReply Send(Request command, CancellationToken cancellation, Func<bool> open)
        {
            var request = (HttpWebRequest)WebRequest.Create(Offer.Origin + DevicePath);
            request.Method = "POST";
            request.ContentType = "application/json";
            request.Accept = "application/json";
            request.AllowAutoRedirect = false;
            request.AllowWriteStreamBuffering = false;
            request.AutomaticDecompression = DecompressionMethods.None;
            request.KeepAlive = false;
            request.Pipelined = false;
            request.ContentLength = command.Length;
            request.Timeout = RequestMilliseconds;
            request.ReadWriteTimeout = RequestMilliseconds;
            request.MaximumResponseHeadersLength = 8;
            if (!Offer.TryAuthorize(request)) return default;

            using (cancellation.Register(() => Abort(request)))
            using (var timeout = new Timer(_ => Abort(request), null, RequestMilliseconds, Timeout.Infinite))
            {
                try
                {
                    if (!open()) return default;
                    using (var stream = request.GetRequestStream())
                    {
                        if (!open()) return default;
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
                                ? new ExchangeReply(response.StatusCode, bytes) : default;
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
            string kx = null, string sign = null)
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
                default: return false;
            }

            if ((attempt != null) != (operation != FronteraTunnelOperation.Poll)
                || (session != null) != (operation != FronteraTunnelOperation.Poll && operation != FronteraTunnelOperation.Prove)
                || (signature != null) != (operation == FronteraTunnelOperation.Prove
                    || operation == FronteraTunnelOperation.RegisterHost || operation == FronteraTunnelOperation.RenewMedia)
                || (kx != null) != (operation == FronteraTunnelOperation.RegisterHost)
                || (sign != null) != (operation == FronteraTunnelOperation.RegisterHost)) return false;

            var fields = new Dictionary<string, object>
            {
                ["protocol"] = Protocol, ["op"] = op, ["generation"] = generation, ["public_key"] = publicKey,
            };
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

        internal static bool TryReadResponse(FronteraTunnelOperation operation, byte[] bytes,
            out Dictionary<string, object> reply)
        {
            reply = null;
            if (!TryDecode(bytes, out var parsed) || !Accepts(operation, parsed)) return false;
            reply = parsed;
            return true;
        }

        private static bool Accepts(FronteraTunnelOperation operation, Dictionary<string, object> reply)
        {
            switch (operation)
            {
                case FronteraTunnelOperation.Poll:
                    return HasState(reply, "registered", "protocol", "state")
                        || HasState(reply, "launch", "protocol", "state", "attempt", "user_id", "role", "challenge");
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
                    value.Add(member, ReadValue(level));
                    SkipWhitespace();
                } while (Take(','));
                Require('}');
                return value;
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
