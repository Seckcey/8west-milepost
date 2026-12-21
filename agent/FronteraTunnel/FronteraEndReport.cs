using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace EightWest.Agent
{
    // Why a session has ended, in the fixed words that Frontera's media peer, its viewer and this Agent share, and the one line that the
    // log gets about it. The peer faces the network. So only known words and numbers of what it says are ever repeated: no name, no
    // title, nothing that was typed, and nothing that somebody has made up.
    internal static class FronteraEndReport
    {
        internal const string Unknown = "unknown", Unavailable = "unavailable";
        private const int MaximumNumbers = 1024;

        private static readonly HashSet<string> Triggers = new HashSet<string>(StringComparer.Ordinal)
        {
            "local_stop", "viewer_stop", "remote_stop", "revoked", "shutdown",
            "lease_expired", "grant_expired", "progress_timeout", "hard_expiry", "authority_expired", "registration_lost",
            "join_timeout", "lane_dropped", "control_send_failed", "media_send_failed", "media_write_timeout", "progress_request_timeout",
            "first_frame_timeout", "frame_timeout", "picture_stale", "capture_failed", "codec_error", "decode_failed", "invalid_picture", "resync_timeout",
            "panel_stop", "panel_closed", "panel_covered_timeout", "panel_broken", "panel_hung", "panel_destroyed",
            "helper_lost", "agent_lost", "remote_session", "session_replaced", "identity_changed", "signed_out",
            "input_unsettled", "helper_unsettled", "peer_unsettled", "viewer_unsettled",
            "invalid_lease", "invalid_signature", "invalid_manifest", "invalid_console_message", "invalid_frame_ack", "invalid_input", "protocol_error", "clock_error", "sequence_exhausted",
            "internal_error", Unknown,
        };
        private static readonly HashSet<string> Origins = new HashSet<string>(StringComparer.Ordinal) { "viewer", "relay", "peer", "agent", "helper" };
        // What the relay's authority signs as the end of a session.
        private static readonly HashSet<string> Terminals = new HashSet<string>(StringComparer.Ordinal)
            { "join_timeout", "progress_timeout", "lease_expired", "hard_expiry", "lane_dropped", "stop_confirmed", "stop_unconfirmed" };
        // Where it first became open whether a key is down, and what was typed there. Not which key.
        private static readonly HashSet<string> InputFirst = new HashSet<string>(StringComparer.Ordinal)
            { "result_unknown", "released_incomplete", "release_timeout", "helper_exit_owed", "settlement_timeout", "suspend_timeout", "none" };
        private static readonly HashSet<string> InputKinds = new HashSet<string>(StringComparer.Ordinal) { "button", "key", "move", "wheel", "release", "none" };
        // These are said in front, or known better on this side.
        private static readonly HashSet<string> Own = new HashSet<string>(StringComparer.Ordinal) { "trigger", "origin", "terminal", "confirmed", "input_recovery_pending", "input_record" };
        private static readonly Regex Name = new Regex(@"\A[a-z][a-z0-9_]{0,39}\z", RegexOptions.CultureInvariant), Number = new Regex(@"\A-?[0-9]{1,20}(\.[0-9]{1,6})?\z", RegexOptions.CultureInvariant);

        internal static string Trigger(string word) => word != null && Triggers.Contains(word) ? word : Unknown;
        internal static string Terminal(string word) => word != null && Terminals.Contains(word) ? word : Unavailable;

        // Who has ended it, as the media peer says in its numbers. Otherwise it was the peer itself.
        internal static string Origin(string summary)
            => (summary ?? "").Split(' ').Where(it => it.StartsWith("origin=", StringComparison.Ordinal)).Select(it => it.Substring(7)).FirstOrDefault(Origins.Contains) ?? "peer";

        // What an observation that ends the attempt is called.
        internal static string Trigger(FronteraObservationReason reason)
        {
            switch (reason)
            {
                case FronteraObservationReason.RemoteSession: return "remote_session";
                case FronteraObservationReason.Competing: return "session_replaced";
                case FronteraObservationReason.IdentityChanged: return "identity_changed";
                case FronteraObservationReason.SignedOut: return "signed_out";
                case FronteraObservationReason.LocalStop: return "panel_broken"; // The panel's own word comes before this one, if it has any.
                case FronteraObservationReason.Exhausted: return "sequence_exhausted";
                default: return Unknown;
            }
        }

        /// <param name="terminal">What the relay's authority has signed as the end, or null.</param>
        /// <param name="numbers">What the media peer has counted.</param>
        /// <param name="pending">It is still open whether a key is down.</param>
        /// <param name="windows">What Windows said before the end, see Windows. Null when nobody had looked.</param>
        /// <param name="record">What became of a file about open keys that nobody could read. Null when there was none.</param>
        internal static string Line(string trigger, string origin, string terminal, bool confirmed, string numbers, bool pending, string windows = null, string record = null)
        {
            string Bit(bool value) => value ? "true" : "false";
            var line = new StringBuilder("ended, trigger=" + Trigger(trigger) + " origin=" + (origin != null && Origins.Contains(origin) ? origin : "agent") + " terminal=" + Terminal(terminal) + " confirmed=" + Bit(confirmed));
            var left = MaximumNumbers;
            foreach (var pair in (numbers ?? "").Split(' '))
            {
                var at = pair.IndexOf('=');
                if (at <= 0 || !Name.IsMatch(pair.Substring(0, at)) || Own.Contains(pair.Substring(0, at)) || !Fixed(pair.Substring(0, at), pair.Substring(at + 1)) || (left -= pair.Length + 1) < 0) continue;
                line.Append(' ').Append(pair);
            }
            return line.Append(" input_recovery_pending=").Append(Bit(pending)).Append(record == null ? "" : " input_record=" + record).Append(windows == null ? "" : " " + windows).ToString();
        }

        // What Windows said last about who is signed in, and how that was judged. Only comparisons with the sign-in that the attempt
        // belongs to, and never who that is.
        internal static string Windows(FronteraObservationReason observed, FronteraSessionEvidence evidence, bool authenticationChanged, bool logonChanged)
        {
            var sessions = evidence?.After ?? evidence?.Before;
            return "observation=" + Word(observed) + " token=" + (evidence == null ? Unavailable : Word(evidence.Token))
                + " active_sessions=" + (sessions == null ? Unavailable : sessions.Count(it => it.State == FronteraSessionEntry.Active).ToString(System.Globalization.CultureInfo.InvariantCulture))
                + " authentication_changed=" + (authenticationChanged ? "true" : "false") + " logon_changed=" + (logonChanged ? "true" : "false");
        }

        // IdentityChanged to identity_changed.
        private static string Word(Enum value) => string.Concat(value.ToString().Select((letter, at) => char.IsUpper(letter) ? (at == 0 ? "" : "_") + char.ToLowerInvariant(letter) : letter.ToString()));

        private static bool Fixed(string name, string value) => name == "input_first" ? InputFirst.Contains(value) : name == "input_kind" ? InputKinds.Contains(value) : Number.IsMatch(value) || value == "true" || value == "false" || value == Unavailable || Triggers.Contains(value) || Origins.Contains(value) || Terminals.Contains(value);
    }
}
