using System;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace EightWest.Agent
{
    internal static class FronteraFleetWake
    {
        internal static byte[] Subscription(long agent, string lease)
        {
            if (agent <= 0 || !FronteraTunnelWire.IsDigest(lease)) throw new ArgumentException();
            var frame = new byte[40];
            for (int i = 7; i >= 0; --i) { frame[i] = (byte)agent; agent >>= 8; }
            var key = FronteraTunnelProof.Hash(Encoding.ASCII.GetBytes("frontera-wake-v1\n" + lease));
            Buffer.BlockCopy(key, 0, frame, 8, 32);
            return frame;
        }

        internal static async Task<bool?> ReadAsync(long agent, string lease, CancellationToken token)
        {
            // The dedicated WSS authority is a protected installer setting. The protocol's
            // fixed host Origin is a different value and is never a network destination.
            string target;
            using (var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var key = root.OpenSubKey(@"SOFTWARE\8WestIT\Agent"))
                target = key?.GetValue("FronteraWakeTarget") as string;
            if (!FronteraTunnelWire.TryEndpoint(target, "wss://", out _, out _)) return null;
            using (var connection = await new NoRedirectRealtimeWebSocketConnector().ConnectWakeAsync(target, token).ConfigureAwait(false))
            {
                var socket = connection.Socket;
                await socket.SendAsync(new ArraySegment<byte>(Subscription(agent, lease)), WebSocketMessageType.Binary, true, token).ConfigureAwait(false);
                var buffer = new byte[5];
                var message = await socket.ReceiveAsync(new ArraySegment<byte>(buffer), token).ConfigureAwait(false);
                if (!message.EndOfMessage || message.MessageType != WebSocketMessageType.Text || message.Count != 4) return null;
                var hint = Encoding.ASCII.GetString(buffer, 0, 4);
                if (hint == "poll") return true;
                if (hint == "idle") return false;
                return null;
            }
        }
    }
}
