using System;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace EightWest.Agent
{
    public interface IRealtimeWebSocketConnector
    {
        Task<RealtimeWebSocketConnection> ConnectAsync(
            Uri target, string subProtocol, CancellationToken cancellationToken);
    }

    /// <summary>Fixed, sanitized failure classification for a refused opening handshake.</summary>
    public sealed class RealtimeWebSocketHandshakeException : Exception
    {
        public string OutcomeCode { get; }

        public RealtimeWebSocketHandshakeException(string outcomeCode, Exception inner = null)
            : base("Realtime WebSocket handshake refused: "
                + RuntimeDiagnostics.SafeToken(outcomeCode, 80), inner)
        {
            OutcomeCode = RuntimeDiagnostics.SafeToken(outcomeCode, 80);
        }
    }

    /// <summary>
    /// Owns the upgraded WebSocket plus the HttpWebResponse/opaque stream that backs it.
    /// Keeping the response alive is required on .NET Framework; disposal releases all three.
    /// </summary>
    public sealed class RealtimeWebSocketConnection : IDisposable
    {
        private readonly IDisposable _handshakeOwner;
        private int _disposed;

        public WebSocket Socket { get; }

        public RealtimeWebSocketConnection(WebSocket socket, IDisposable handshakeOwner)
        {
            Socket = socket ?? throw new ArgumentNullException(nameof(socket));
            _handshakeOwner = handshakeOwner;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { Socket.Dispose(); }
            finally { try { _handshakeOwner?.Dispose(); } catch { } }
        }
    }

    /// <summary>
    /// Response abstraction used to retain the opaque upgraded stream. The public constructor is
    /// an assertion-harness seam; production wraps a real HttpWebResponse without copying headers.
    /// </summary>
    public sealed class RealtimeWebSocketHandshakeResponse : IDisposable
    {
        private readonly IDisposable _owner;
        private int _disposed;

        public int StatusCode { get; }
        public Uri ResponseUri { get; }
        public WebHeaderCollection Headers { get; }
        public Stream Stream { get; }

        public RealtimeWebSocketHandshakeResponse(int statusCode, Uri responseUri,
            WebHeaderCollection headers, Stream stream, IDisposable owner)
        {
            StatusCode = statusCode;
            ResponseUri = responseUri;
            Headers = headers;
            Stream = stream;
            _owner = owner;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { Stream?.Dispose(); }
            finally { try { _owner?.Dispose(); } catch { } }
        }
    }

    /// <summary>
    /// .NET Framework 4.8 WebSocket connector whose actual opening handshake cannot redirect.
    /// It uses the framework's WebSocket-capable HttpWebRequest so Windows proxy and certificate
    /// validation behavior are preserved, but sets AllowAutoRedirect=false before any network IO.
    /// No bearer token is accepted by this API; authentication is sent only as a WebSocket frame
    /// after this class has validated an exact 101 response from the configured WSS target.
    /// </summary>
    public sealed class NoRedirectRealtimeWebSocketConnector : IRealtimeWebSocketConnector
    {
        private const int BufferSize = 16 * 1024;
        private const int HandshakeTimeoutMilliseconds = 15000;
        private const string AcceptGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

        private readonly Func<HttpWebRequest, CancellationToken,
            Task<RealtimeWebSocketHandshakeResponse>> _transport;
        private readonly Func<Stream, string, WebSocket> _webSocketFactory;

        static NoRedirectRealtimeWebSocketConnector()
        {
            // Public .NET Framework API used by ClientWebSocket itself. It registers ws/wss
            // WebRequest creators that produce a WebSocket-capable HttpWebRequest/opaque stream.
            WebSocket.RegisterPrefixes();
        }

        public NoRedirectRealtimeWebSocketConnector()
            : this(null, null)
        {
        }

        /// <summary>Dependency seams for deterministic handshake/cancellation/disposal assertions.</summary>
        public NoRedirectRealtimeWebSocketConnector(
            Func<HttpWebRequest, CancellationToken,
                Task<RealtimeWebSocketHandshakeResponse>> transport,
            Func<Stream, string, WebSocket> webSocketFactory)
        {
            _transport = transport ?? SendHandshakeAsync;
            _webSocketFactory = webSocketFactory ?? CreateFrameworkWebSocket;
        }

        public async Task<RealtimeWebSocketConnection> ConnectAsync(
            Uri target, string subProtocol, CancellationToken cancellationToken)
        {
            return await OpenAsync(target, subProtocol, CreateHandshakeRequest(target, subProtocol), cancellationToken).ConfigureAwait(false);
        }

        internal Task<RealtimeWebSocketConnection> ConnectWakeAsync(string target, CancellationToken cancellation)
        {
            if (!FronteraTunnelWire.TryEndpoint(target, "wss://", out _, out _)) throw new ArgumentException(nameof(target));
            var uri = new Uri(target + "/frontera/v2/wake");
            var request = HandshakeRequest(uri, null);
            request.Headers["Origin"] = FronteraTunnelWire.HostOrigin;
            return OpenAsync(uri, null, request, cancellation);
        }

        private async Task<RealtimeWebSocketConnection> OpenAsync(Uri target, string subProtocol,
            HttpWebRequest request, CancellationToken cancellationToken)
        {
            RealtimeWebSocketHandshakeResponse response = null;
            try
            {
                response = await _transport(request, cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                string outcome;
                if (!ValidateHandshake(target, subProtocol, request.Headers["Sec-WebSocket-Key"],
                        response, out outcome))
                    throw new RealtimeWebSocketHandshakeException(outcome);

                var socket = _webSocketFactory(response.Stream, subProtocol);
                var connection = new RealtimeWebSocketConnection(socket, response);
                response = null; // ownership transferred to the connection
                return connection;
            }
            finally
            {
                response?.Dispose();
            }
        }

        /// <summary>
        /// Creates the exact production request without sending it. Public for the assertion
        /// harness to prove redirect and credential policy on the framework request itself.
        /// </summary>
        public static HttpWebRequest CreateHandshakeRequest(Uri target, string subProtocol)
        {
            if (!IsAllowedTarget(target))
                throw new RealtimeWebSocketHandshakeException("target_not_wss");
            if (string.IsNullOrWhiteSpace(subProtocol))
                throw new RealtimeWebSocketHandshakeException("subprotocol_missing");

            return HandshakeRequest(target, subProtocol);
        }

        private static HttpWebRequest HandshakeRequest(Uri target, string subProtocol)
        {
            var request = WebRequest.Create(target) as HttpWebRequest;
            if (request == null)
                throw new RealtimeWebSocketHandshakeException("websocket_request_unavailable");

            // This is the security boundary: the actual Upgrade request never follows any 3xx.
            request.AllowAutoRedirect = false;
            request.Method = "GET";
            request.Timeout = HandshakeTimeoutMilliseconds;
            request.ReadWriteTimeout = HandshakeTimeoutMilliseconds;
            request.PreAuthenticate = false;
            request.UseDefaultCredentials = false;
            request.Credentials = null;
            request.Proxy = WebRequest.DefaultWebProxy;
            if (subProtocol != null) request.Headers["Sec-WebSocket-Protocol"] = subProtocol;
            return request;
        }

        public static bool IsAllowedTarget(Uri target)
            => target != null && target.IsAbsoluteUri
                && string.Equals(target.Scheme, "wss",
                    StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(target.Host)
                && string.IsNullOrEmpty(target.UserInfo)
                && string.IsNullOrEmpty(target.Fragment);

        /// <summary>Pure response policy used before the token can enter a WebSocket frame.</summary>
        public static bool ValidateHandshake(Uri target, string subProtocol, string requestKey,
            RealtimeWebSocketHandshakeResponse response, out string outcome)
        {
            if (response == null)
            {
                outcome = "response_missing";
                return false;
            }
            if (response.StatusCode >= 300 && response.StatusCode <= 399)
            {
                outcome = "redirect_refused";
                return false;
            }
            if (response.StatusCode != (int)HttpStatusCode.SwitchingProtocols)
            {
                outcome = "status_not_101";
                return false;
            }
            if (!IsExactResponseTarget(target, response.ResponseUri))
            {
                outcome = "response_target_mismatch";
                return false;
            }
            if (response.Headers == null)
            {
                outcome = "headers_missing";
                return false;
            }
            if (!HeaderEqualsToken(response.Headers["Upgrade"], "websocket"))
            {
                outcome = "upgrade_header_invalid";
                return false;
            }
            if (!HeaderEqualsToken(response.Headers["Connection"], "Upgrade"))
            {
                outcome = "connection_header_invalid";
                return false;
            }
            if (string.IsNullOrEmpty(requestKey)
                || !string.Equals(response.Headers["Sec-WebSocket-Accept"],
                    ComputeExpectedAccept(requestKey), StringComparison.Ordinal))
            {
                outcome = "accept_header_invalid";
                return false;
            }
            if (!string.Equals(response.Headers["Sec-WebSocket-Protocol"],
                    subProtocol, StringComparison.Ordinal))
            {
                outcome = "subprotocol_invalid";
                return false;
            }
            if (!string.IsNullOrWhiteSpace(response.Headers["Sec-WebSocket-Extensions"]))
            {
                outcome = "extensions_not_requested";
                return false;
            }
            if (response.Stream == null || !response.Stream.CanRead || !response.Stream.CanWrite)
            {
                outcome = "opaque_stream_invalid";
                return false;
            }
            outcome = "accepted";
            return true;
        }

        public static string ComputeExpectedAccept(string requestKey)
        {
            if (string.IsNullOrEmpty(requestKey)) return "";
            using (var sha1 = SHA1.Create()) // RFC 6455 handshake transform, not a signature primitive
            {
                var bytes = Encoding.ASCII.GetBytes(requestKey + AcceptGuid);
                return Convert.ToBase64String(sha1.ComputeHash(bytes));
            }
        }

        private static async Task<RealtimeWebSocketHandshakeResponse> SendHandshakeAsync(
            HttpWebRequest request, CancellationToken cancellationToken)
        {
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                timeout.CancelAfter(HandshakeTimeoutMilliseconds);
                using (timeout.Token.Register(() =>
                {
                    try { request.Abort(); } catch { }
                }))
                {
                    try
                    {
                        var response = (HttpWebResponse)await request.GetResponseAsync()
                            .ConfigureAwait(false);
                        return Wrap(response);
                    }
                    catch (WebException ex)
                    {
                        var errorResponse = ex.Response as HttpWebResponse;
                        if (errorResponse != null && !timeout.IsCancellationRequested)
                            return Wrap(errorResponse);
                        try { errorResponse?.Dispose(); } catch { }
                        if (cancellationToken.IsCancellationRequested)
                            throw new OperationCanceledException(cancellationToken);
                        if (timeout.IsCancellationRequested)
                            throw new RealtimeWebSocketHandshakeException("handshake_timeout", ex);
                        throw new RealtimeWebSocketHandshakeException("transport_failed", ex);
                    }
                }
            }
        }

        private static RealtimeWebSocketHandshakeResponse Wrap(HttpWebResponse response)
        {
            try
            {
                return new RealtimeWebSocketHandshakeResponse((int)response.StatusCode,
                    response.ResponseUri, response.Headers, response.GetResponseStream(), response);
            }
            catch
            {
                try { response.Dispose(); } catch { }
                throw;
            }
        }

        private static WebSocket CreateFrameworkWebSocket(Stream stream, string subProtocol)
            => WebSocket.CreateClientWebSocket(stream, subProtocol, BufferSize, BufferSize,
                TimeSpan.Zero, useZeroMaskingKey: false,
                internalBuffer: WebSocket.CreateClientBuffer(BufferSize, BufferSize));

        private static bool HeaderEqualsToken(string value, string expected)
            => !string.IsNullOrWhiteSpace(value)
                && string.Equals(value.Trim(), expected, StringComparison.OrdinalIgnoreCase);

        private static bool IsExactResponseTarget(Uri target, Uri responseUri)
        {
            if (!IsAllowedTarget(target) || responseUri == null || !responseUri.IsAbsoluteUri)
                return false;
            if (!string.Equals(responseUri.Scheme, Uri.UriSchemeHttps,
                    StringComparison.OrdinalIgnoreCase)
                && !string.Equals(responseUri.Scheme, "wss",
                    StringComparison.OrdinalIgnoreCase))
                return false;
            if (!string.IsNullOrEmpty(responseUri.UserInfo)
                || !string.IsNullOrEmpty(responseUri.Fragment)) return false;
            return string.Equals(target.DnsSafeHost, responseUri.DnsSafeHost,
                       StringComparison.OrdinalIgnoreCase)
                && target.Port == responseUri.Port
                && string.Equals(target.PathAndQuery, responseUri.PathAndQuery,
                    StringComparison.Ordinal);
        }
    }
}
