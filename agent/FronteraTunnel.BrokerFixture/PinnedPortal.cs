using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using EightWest.Agent;
using Proof = EightWest.Agent.FronteraTunnelProof;

internal sealed class PinnedPortal
{
    private const string HeartbeatPath = "/api/heartbeat.php";
    private const int HeartbeatLimit = 16 * 1024;
    private readonly string _certificatePin;
    internal string Origin { get; }

    internal PinnedPortal(int port, string certificatePin)
    {
        Origin = "https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture);
        _certificatePin = certificatePin;
    }

    internal async Task<Dictionary<string, object>> HeartbeatAsync(string bearer, CancellationToken cancellation)
    {
        var request = CreateRequest(HeartbeatPath);
        request.Headers[HttpRequestHeader.Authorization] = "Bearer " + bearer;
        var bytes = await SendAsync(request, Encoding.ASCII.GetBytes("{\"agent_version\":\"1.31.1\"}"), HeartbeatLimit, cancellation);
        return new JavaScriptSerializer { MaxJsonLength = HeartbeatLimit, RecursionLimit = 16 }
            .Deserialize<Dictionary<string, object>>(new UTF8Encoding(false, true).GetString(bytes));
    }

    internal Task<byte[]> DeviceAsync(FronteraTunnelOffer offer, byte[] body, CancellationToken cancellation)
    {
        var request = CreateRequest(FronteraTunnelWire.DevicePath);
        Program.Require(offer.TryAuthorize(request), "fixed device route");
        return SendAsync(request, body, FronteraTunnelWire.MaxBytes, cancellation);
    }

    private HttpWebRequest CreateRequest(string path)
    {
        var request = (HttpWebRequest)WebRequest.Create(Origin + path);
        request.Proxy = null;
        request.Method = "POST";
        request.ContentType = "application/json";
        request.Accept = "application/json";
        request.AllowAutoRedirect = false;
        request.KeepAlive = false;
        request.MaximumResponseHeadersLength = 8;
        request.ServerCertificateValidationCallback = (_, certificate, __, errors) =>
            certificate != null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
            && Proof.Hex(Proof.Hash(certificate.GetRawCertData())) == _certificatePin;
        return request;
    }

    private static async Task<byte[]> SendAsync(HttpWebRequest request, byte[] body, int limit, CancellationToken cancellation)
    {
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            var token = deadline.Token;
            using (token.Register(request.Abort))
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    request.ContentLength = body.Length;
                    using (var upload = await request.GetRequestStreamAsync())
                        await upload.WriteAsync(body, 0, body.Length, token);

                    using (var response = (HttpWebResponse)await request.GetResponseAsync())
                    {
                        Program.Require(response.StatusCode == HttpStatusCode.OK && response.ResponseUri == request.RequestUri
                            && response.ContentLength <= limit && string.IsNullOrEmpty(response.ContentEncoding), "bounded PHP JSON response");
                        using (var download = response.GetResponseStream())
                        using (var output = new MemoryStream())
                        {
                            var buffer = new byte[1024];
                            int count;
                            while ((count = await download.ReadAsync(buffer, 0, buffer.Length, token)) != 0)
                            {
                                Program.Require(output.Length + count <= limit, "PHP response exceeded its bound");
                                output.Write(buffer, 0, count);
                            }
                            token.ThrowIfCancellationRequested();
                            return output.ToArray();
                        }
                    }
                }
                catch (WebException error)
                {
                    error.Response?.Dispose();
                    throw;
                }
                finally { request.Abort(); }
            }
        }
    }
}
