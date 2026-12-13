using System;

namespace EightWest.Desktop
{
    public sealed class ConnectionLease
    {
        public int version { get; set; }
        public string pairing_id { get; set; }
        public long expires_at { get; set; }
        public long server_unix_ms { get; set; }
    }

    // Connection metadata only. This object has no task/grant/journal authority.
    public sealed class PairingLifetime
    {
        private readonly string pairing;
        private long lastServerMilliseconds;
        public long ExpiresAt { get; private set; }
        public bool Active { get; private set; } = true;
        public PairingLifetime(string pairing, long expires, long now)
        {
            if (!DesktopContract.IsId(pairing) || expires <= now || expires > now + 3600)
                throw new InvalidOperationException("pairing_invalid");
            this.pairing = pairing; ExpiresAt = expires;
        }
        public void Disconnect() { Active = false; }
        public void Accept(ConnectionLease lease, long now, long elapsedMilliseconds)
        {
            if (!Active || ExpiresAt <= now) throw new InvalidOperationException("pairing_expired");
            if (lease == null || lease.version != 1 || lease.pairing_id != pairing
                || lease.server_unix_ms < 1600000000000L || lease.server_unix_ms > 4102444800000L
                || elapsedMilliseconds < 0 || elapsedMilliseconds > 3000
                || lease.server_unix_ms < lastServerMilliseconds)
                throw new InvalidOperationException("connection_lease_invalid");
            var serverNow = checked((lease.server_unix_ms + elapsedMilliseconds + 999) / 1000);
            if (ExpiresAt <= serverNow || lease.expires_at <= serverNow
                || lease.expires_at > lease.server_unix_ms / 1000 + 1800)
                throw new InvalidOperationException("connection_lease_invalid");
            ExpiresAt = lease.expires_at; lastServerMilliseconds = lease.server_unix_ms;
        }
    }
}
