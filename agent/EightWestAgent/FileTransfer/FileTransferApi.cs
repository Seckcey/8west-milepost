using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    internal interface ITransferApi
    {
        ContentResponse OpenTransferContent(int jobId, long offset, CancellationToken stop);
        UploadReply PostTransferChunk(int jobId, long offset, byte[] buffer, int count, CancellationToken stop);
        UploadReply PostTransferFinal(int jobId, long total, string sha256, CancellationToken stop);
        int PostTransferResult(int jobId, bool ok, string output, CancellationToken stop);
    }

    internal sealed class ContentResponse : IDisposable
    {
        internal int Status, RetryAfter;
        internal long Length;
        internal string Range;
        internal Stream Stream;
        internal HttpWebResponse Response;
        internal CancellationTokenRegistration Abort;

        public void Dispose()
        {
            try { Stream?.Dispose(); }
            finally
            {
                Abort.Dispose();
                Response?.Dispose();
            }
        }
    }

    internal sealed class UploadReply
    {
        internal int Status, RetryAfter;
        internal long Bytes = -1;
    }

    public partial class ApiClient : ITransferApi
    {
        internal static void WriteTransferBody(Stream stream, byte[] body, int count, CancellationToken stop)
        {
            const int slice = 16384;
            for (int offset = 0; offset < count; offset += slice)
            {
                stop.ThrowIfCancellationRequested();
                stream.Write(body, offset, Math.Min(slice, count - offset));
            }
        }

        private ContentResponse TransferRequest(string path, long offset, byte[] body, int count, CancellationToken stop,
            bool json = false)
        {
            stop.ThrowIfCancellationRequested();
            var req = CreateRequest(body == null ? "GET" : "POST", path, true, 60000, false);
            req.ReadWriteTimeout = 120000;
            req.ConnectionGroupName = "MilepostFileTransfer";
            req.Headers["Accept-Encoding"] = "identity";
            if (body == null)
            {
                req.Accept = "application/octet-stream";
                if (offset > 0) req.AddRange(offset);
            }
            var response = new ContentResponse { Abort = stop.Register(() => AbortQuiet(req)) };
            try
            {
                try
                {
                    if (body != null)
                    {
                        req.ContentType = json ? "application/json" : "application/octet-stream";
                        req.ContentLength = count;
                        req.AllowWriteStreamBuffering = false;
                        if (count > 0)
                            using (var stream = req.GetRequestStream()) WriteTransferBody(stream, body, count, stop);
                    }
                    response.Response = (HttpWebResponse)req.GetResponse();
                }
                catch (WebException e) when (e.Response is HttpWebResponse)
                {
                    response.Response = (HttpWebResponse)e.Response;
                }
                var http = response.Response;
                response.Status = (int)http.StatusCode;
                if (json)
                {
                    if ((response.Status == 404 || response.Status == 410) && !IsTransferRefusal(http))
                        response.Status = 0;
                    return response;
                }
                if ((response.Status == 200 || response.Status == 206) && !string.IsNullOrEmpty(http.ContentEncoding)
                    && !string.Equals(http.ContentEncoding, "identity", StringComparison.OrdinalIgnoreCase))
                    throw new FileTransferRefused(body == null ? "download_failed" : "upload_failed", response.Status);
                response.Length = http.ContentLength;
                response.Range = http.Headers["Content-Range"];
                response.RetryAfter = ApiException.ParseRetryAfter(http.Headers["Retry-After"]) ?? 1;
                response.Stream = http.GetResponseStream();
                return response;
            }
            catch
            {
                response.Dispose();
                AbortQuiet(req);
                throw;
            }
        }

        ContentResponse ITransferApi.OpenTransferContent(int jobId, long offset, CancellationToken stop) =>
            TransferRequest("/api/file_transfer_content.php?job=" + jobId, offset, null, 0, stop);

        UploadReply ITransferApi.PostTransferChunk(int jobId, long offset, byte[] buffer, int count, CancellationToken stop) =>
            TransferUpload(jobId, offset, "", buffer, count, stop);

        UploadReply ITransferApi.PostTransferFinal(int jobId, long total, string sha256, CancellationToken stop) =>
            TransferUpload(jobId, total, "&final=1&sha256=" + sha256 + "&bytes=" + total, Array.Empty<byte>(), 0, stop);

        private UploadReply TransferUpload(int jobId, long offset, string suffix, byte[] body, int count, CancellationToken stop)
        {
            var path = "/api/file_transfer_upload.php?job=" + jobId + "&offset=" + offset + suffix;
            using (var response = TransferRequest(path, 0, body, count, stop))
            {
                var reply = new UploadReply { Status = response.Status, RetryAfter = response.RetryAfter };
                if (reply.Status != 200 && reply.Status != 409) return reply;
                var bytes = new byte[2049];
                int length = 0;
                while (length < bytes.Length)
                {
                    int n = response.Stream.Read(bytes, length, bytes.Length - length);
                    if (n == 0) break;
                    length += n;
                }
                if (response.Length >= 0 && length < response.Length && length < bytes.Length)
                    throw new EndOfStreamException();
                if (FileTransferRules.TryObject(Encoding.UTF8.GetString(bytes, 0, length), out var fields)
                    && fields.Count == 2 && fields.TryGetValue("ok", out var ok) && Equals(ok, reply.Status == 200)
                    && fields.TryGetValue("bytes", out var size) && size is long committed && committed >= 0
                    && committed <= FileTransferRules.MaxBytes) reply.Bytes = committed;
                return reply;
            }
        }

        private static bool IsTransferRefusal(HttpWebResponse response)
        {
            // Only the typed jobs.php refusal authorizes removal of a published file.
            const string expected = "{\"ok\":false,\"error\":\"Transfer unavailable\"}";
            if (!string.Equals(response.ContentType?.Split(';')[0].Trim(), "application/json", StringComparison.OrdinalIgnoreCase)
                || response.ContentLength >= 0 && response.ContentLength != expected.Length
                || !string.IsNullOrEmpty(response.ContentEncoding)
                    && !string.Equals(response.ContentEncoding, "identity", StringComparison.OrdinalIgnoreCase)) return false;
            using (var stream = response.GetResponseStream())
            {
                foreach (char c in expected)
                    if (stream.ReadByte() != c) return false;
                return stream.ReadByte() == -1;
            }
        }

        int ITransferApi.PostTransferResult(int jobId, bool ok, string output, CancellationToken stop)
        {
            var body = new JavaScriptSerializer().Serialize(new {
                job_id = jobId, status = ok ? "done" : "error", exit_code = ok ? 0 : 1, output
            });
            var data = Encoding.UTF8.GetBytes(body);
            using (var response = TransferRequest("/api/jobs.php", 0, data, data.Length, stop, true))
                return response.Status;
        }
    }
}
