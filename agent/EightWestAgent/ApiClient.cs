using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    /// <summary>HTTP client for the 8 West portal API. JSON over HTTPS with a Bearer token.</summary>
    public partial class ApiClient
    {
        private readonly string _baseUrl;
        private string _token;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16_000_000 };

        public ApiClient(string baseUrl, string token = null)
        {
            _baseUrl = baseUrl.TrimEnd('/');
            _token = token;
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11;
        }

        public void SetToken(string token) => System.Threading.Volatile.Write(ref _token, token);

        public Dictionary<string, object> Post(string path, object body, bool auth = true)
            => Send("POST", path, body, auth);

        internal const string HeartbeatPath = "/api/heartbeat.php";

        internal HttpWebRequest PrepareHeartbeat()
            => CreateRequest("POST", HeartbeatPath, true, 30000, false);

        internal Dictionary<string, object> SendHeartbeat(HttpWebRequest request, object body, out bool successful)
            => SendPrepared(request, body, out successful);

        internal void PostInstallStage(string token, Dictionary<string,object> body)
        {
            var request = CreateRequest("POST", "/installer_stage.php", false, 5000, true);
            request.ConnectionGroupName = "MilepostInstallFunnel";
            request.Headers["Authorization"] = "Milepost-Enroll-Token " + token;
            using (var deadline = new System.Threading.Timer(_ => AbortQuiet(request), null, 5000, System.Threading.Timeout.Infinite))
            {
                WriteJson(request, body, null, null);
                try { using (request.GetResponse()) { } }
                catch (WebException ex) { ex.Response?.Close(); }
            }
        }

        /// <summary>
        /// Dedicated bounded POST used by the SNMP interface snapshot path. The generic API
        /// methods intentionally retain their existing fixed-timeout behavior. Here the complete
        /// serialization, request-stream write, and response read run behind the caller's live
        /// cancellation/deadline fence; closing that fence aborts the in-flight request.
        /// </summary>
        public bool TryPostBounded(
            string path,
            object body,
            Func<bool> cancelled,
            Func<int> remainingMilliseconds,
            out Dictionary<string, object> response)
        {
            response = null;
            if (!TryReadBudget(cancelled, remainingMilliseconds, out var remaining)) return false;

            var request = CreateRequest("POST", path, true, Math.Min(30000, remaining), true);
            if (!TryReadBudget(cancelled, remainingMilliseconds, out remaining))
            {
                AbortQuiet(request);
                return false;
            }
            request.Timeout = Math.Max(1, Math.Min(request.Timeout, remaining));
            request.ReadWriteTimeout = Math.Max(1, Math.Min(request.ReadWriteTimeout, remaining));

            return TryRunBoundedOperation(
                cancelled,
                remainingMilliseconds,
                () => SendPrepared(request, body, cancelled, remainingMilliseconds),
                () => AbortQuiet(request),
                out response);
        }

        public Dictionary<string, object> Get(string path, bool auth = true)
            => Send("GET", path, null, auth);

        private Dictionary<string, object> Send(string method, string path, object body, bool auth)
        {
            var request = CreateRequest(method, path, auth, 30000, false);
            return SendPrepared(request, body);
        }

        private HttpWebRequest CreateRequest(
            string method,
            string path,
            bool auth,
            int timeoutMilliseconds,
            bool boundStreamTimeout)
        {
            var url = _baseUrl + path;
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = method;
            req.Timeout = Math.Max(1, timeoutMilliseconds);
            if (boundStreamTimeout) req.ReadWriteTimeout = Math.Max(1, timeoutMilliseconds);
            req.UserAgent = "EightWestAgent/" + Worker.Version;
            req.Accept = "application/json";
            // Enrollment bodies and authenticated requests both carry secrets. The Milepost API
            // serves responses directly; never let framework redirects replay either credential
            // or body to another endpoint.
            req.AllowAutoRedirect = false;
            var bearer = auth ? System.Threading.Volatile.Read(ref _token) : null;
            if (!string.IsNullOrEmpty(bearer))
                req.Headers["Authorization"] = "Bearer " + bearer;
            return req;
        }

        private Dictionary<string, object> SendPrepared(
            HttpWebRequest req,
            object body,
            Func<bool> cancelled = null,
            Func<int> remainingMilliseconds = null)
            => SendPrepared(req, body, out _, cancelled, remainingMilliseconds);

        private Dictionary<string, object> SendPrepared(
            HttpWebRequest req,
            object body,
            out bool successful,
            Func<bool> cancelled = null,
            Func<int> remainingMilliseconds = null)
        {
            successful = false;
            RequireBudget(cancelled, remainingMilliseconds);
            if (body != null) WriteJson(req, body, cancelled, remainingMilliseconds);

            try
            {
                RequireBudget(cancelled, remainingMilliseconds);
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream()))
                {
                    var statusCode = (int)resp.StatusCode;
                    if (statusCode >= 300 && statusCode < 400)
                        throw new ApiException(statusCode, "redirect_refused");
                    RequireBudget(cancelled, remainingMilliseconds);
                    var raw = sr.ReadToEnd();
                    RequireBudget(cancelled, remainingMilliseconds);
                    var parsed = Parse(raw);
                    RequireBudget(cancelled, remainingMilliseconds);
                    successful = statusCode >= 200 && statusCode < 300;
                    return parsed;
                }
            }
            catch (WebException ex)
            {
                var resp = ex.Response as HttpWebResponse;
                if (resp != null)
                {
                    using (resp)
                    {
                        RequireBudget(cancelled, remainingMilliseconds);
                        throw new ApiException((int)resp.StatusCode, "request_failed",
                            ApiException.ParseRetryAfter(resp.Headers["Retry-After"]));
                    }
                }
                throw new ApiException(0, RuntimeDiagnostics.DescribeException(ex));
            }
        }

        private static void RequireBudget(
            Func<bool> cancelled,
            Func<int> remainingMilliseconds)
        {
            // Null/null is the intentionally unchanged generic API path. A bounded caller must
            // provide both callbacks, and every stage fails closed when either callback refuses.
            if (cancelled == null && remainingMilliseconds == null) return;
            if (!TryReadBudget(cancelled, remainingMilliseconds, out _))
                throw new OperationCanceledException("bounded API request fence closed");
        }

        /// <summary>
        /// Deterministic bounded-operation seam shared by the production interface POST and the
        /// pure harness. The operation is never started behind a closed fence. Once started, the
        /// abort callback is invoked when cancellation or deadline becomes observable, and no
        /// result escapes unless the fence is still open after the operation completes.
        /// </summary>
        public static bool TryRunBoundedOperation(
            Func<bool> cancelled,
            Func<int> remainingMilliseconds,
            Func<Dictionary<string, object>> operation,
            Action abort,
            out Dictionary<string, object> response)
        {
            response = null;
            if (operation == null || abort == null
                || !TryReadBudget(cancelled, remainingMilliseconds, out var remaining)) return false;

            // The operation blocks until the request ends, and the caller blocks here watching the
            // fence. Run the operation on its own thread: a thread-pool thread held this long
            // starves a small pool (two threads on a two-processor computer) for about a second.
            var task = Task.Factory.StartNew(() =>
            {
                if (!TryReadBudget(cancelled, remainingMilliseconds, out _))
                    throw new OperationCanceledException("bounded API request fence closed");
                return operation();
            }, System.Threading.CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            var waits = new Task[] { task };
            while (true)
            {
                if (!TryReadBudget(cancelled, remainingMilliseconds, out remaining))
                {
                    ObserveAfterAbort(task, abort);
                    return false;
                }
                if (task.IsCompleted)
                {
                    if (!TryReadBudget(cancelled, remainingMilliseconds, out _))
                    {
                        ObserveAfterAbort(task, abort);
                        return false;
                    }
                    response = task.GetAwaiter().GetResult();
                    return true;
                }
                Task.WaitAny(waits, Math.Max(1, Math.Min(10, remaining)));
            }
        }

        private static bool TryReadBudget(
            Func<bool> cancelled,
            Func<int> remainingMilliseconds,
            out int remaining)
        {
            remaining = 0;
            if (cancelled == null || remainingMilliseconds == null) return false;
            try
            {
                if (cancelled()) return false;
                remaining = remainingMilliseconds();
                return remaining > 0;
            }
            catch
            {
                return false;
            }
        }

        private static void ObserveAfterAbort(
            Task<Dictionary<string, object>> task,
            Action abort)
        {
            try { abort(); } catch { }
            task.ContinueWith(
                completed => { var ignored = completed.Exception; },
                TaskContinuationOptions.OnlyOnFaulted);
        }

        private static void AbortQuiet(HttpWebRequest request)
        {
            try { request?.Abort(); } catch { }
        }

        private void WriteJson(HttpWebRequest req, object body, Func<bool> cancelled, Func<int> remainingMilliseconds)
        {
            req.ContentType = "application/json";
            var serialized = _json.Serialize(body);
            RequireBudget(cancelled, remainingMilliseconds);
            var data = Encoding.UTF8.GetBytes(serialized);
            RequireBudget(cancelled, remainingMilliseconds);
            req.ContentLength = data.Length;
            using (var stream = req.GetRequestStream())
            {
                RequireBudget(cancelled, remainingMilliseconds);
                stream.Write(data, 0, data.Length);
                RequireBudget(cancelled, remainingMilliseconds);
            }
        }

        private Dictionary<string, object> Parse(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return new Dictionary<string, object>();
            return _json.Deserialize<Dictionary<string, object>>(s) ?? new Dictionary<string, object>();
        }
    }

    public class ApiException : Exception
    {
        public int StatusCode { get; }
        public int? RetryAfter { get; }
        public ApiException(int code, string message, int? retryAfter = null) : base($"HTTP {code}: {message}")
        { StatusCode = code; RetryAfter = retryAfter; }

        internal static int? ParseRetryAfter(string value) =>
            int.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
                && seconds <= 2592000 ? seconds : (int?)null;
    }
}
