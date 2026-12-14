using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    internal sealed class PushRequest
    {
        internal string Name, Sha256;
        internal long Bytes;
    }

    internal sealed class PullRequest
    {
        internal string Path;
    }

    internal static class FileTransferRules
    {
        internal const long MaxBytes = 104857600;
        internal const int ChunkBytes = 1048576;
        internal const string SendDir = @"C:\ProgramData\Milepost\Transfers";
        internal static readonly string[] Reasons = {
            "too_large", "not_found", "not_a_file", "is_a_link", "protected_path", "hash_mismatch",
            "no_space", "access_denied", "write_failed", "download_failed", "upload_failed", "timed_out"
        };

        private static readonly string[] Component = {
            ".ssh", ".gnupg", ".aws", ".azure", ".kube", "credentials", "protect", "vault",
            "keyrings", "cryptneturlcache", "ngc", "key4.db", "logins.json", "login data", "web data", "cookies"
        };
        private static readonly string[] Subpath = {
            "/microsoft/crypto/", "/microsoft/credentials/", "/system32/config/", "/windows/repair/",
            "/system volume information/", "/windows/ntds/", "/microsoft/tokenbroker/", "/programdata/8westit/",
            "/rustdesk/config/", "/wlansvc/profiles/"
        };
        private static readonly string[] PathEnding = { "/.docker/config.json" };
        private static readonly string[] Basename = {
            "local state", "signons.sqlite", "unattend.xml", "autounattend.xml", ".git-credentials", ".netrc", "_netrc"
        };
        private static readonly string[] BasenamePattern = {
            @"\A(?:ntuser\.dat|usrclass\.dat|ntds\.dit|login data(?: for account)?|web data|cookies|key[34]\.db)(?:[.-].*)?\z",
            @"\Aid_(?:rsa|ecdsa|ed25519|dsa)(?:-cert(?:\.pub)?)?\z",
            @"\.(?:kdbx?|pfx|p12|keychain(?:-db)?|ppk|pem|key)\z",
            @"\A(?:sam|security|system)(?:\.(?:sav|save|hiv|hive|bak|old|reg))?\z",
            @"\Alsass.*\.dmp\z"
        };
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly Regex Device = new Regex(
            @"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:LPT|COM)[0-9¹²³])(?:\.|\z)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        internal static string CleanName(string value, bool requireComplete)
        {
            if (value == null || value.Length > 4096) return null;
            try { if (Utf8.GetByteCount(value) > 4096) return null; }
            catch (EncoderFallbackException) { return null; }
            var name = value.Substring(Math.Max(value.LastIndexOf('/'), value.LastIndexOf('\\')) + 1);
            if (requireComplete && Utf8.GetByteCount(name) > 120) return null;
            var clean = new StringBuilder();
            for (int i = 0; i < name.Length;)
            {
                var category = CharUnicodeInfo.GetUnicodeCategory(name, i);
                var length = char.IsSurrogatePair(name, i) ? 2 : 1;
                if (category != UnicodeCategory.Control && category != UnicodeCategory.Format)
                    clean.Append(name, i, length);
                i += length;
            }
            var bytes = Utf8.GetBytes(clean.ToString().Trim(' '));
            int end = Math.Min(120, bytes.Length);
            while (end < bytes.Length && (bytes[end] & 0xc0) == 0x80) end--;
            name = Utf8.GetString(bytes, 0, end).TrimEnd('.', ' ');
            return name.Length == 0 || name.IndexOfAny("<>:\"|?*".ToCharArray()) >= 0 || Device.IsMatch(name) ? null : name;
        }

        internal static bool IsPullPath(string path)
        {
            if (path == null || path.Length > 240 || !Regex.IsMatch(path, @"\A[A-Za-z]:\\") || path.Contains("/")) return false;
            try { if (Utf8.GetByteCount(path) > 240) return false; }
            catch (EncoderFallbackException) { return false; }
            var parts = path.Substring(3).Split('\\');
            foreach (var part in parts)
            {
                if (part.Length == 0 || part[0] == ' ' || part.EndsWith(" ", StringComparison.Ordinal)
                    || part.EndsWith(".", StringComparison.Ordinal) || part.IndexOfAny("<>:\"|?*".ToCharArray()) >= 0
                    || CleanName(part, false) == null) return false;
                for (int i = 0; i < part.Length; i += char.IsSurrogatePair(part, i) ? 2 : 1)
                {
                    var category = CharUnicodeInfo.GetUnicodeCategory(part, i);
                    if (category == UnicodeCategory.Control || category == UnicodeCategory.Format) return false;
                }
            }
            return CleanName(parts.Last(), true) != null;
        }

        internal static bool IsCredentialStore(string path)
        {
            // Framework invariant casing alone misses these Windows aliases.
            var normalized = path.Substring(2).Replace('\\', '/').Replace('ſ', 's').Replace('K', 'k').ToLowerInvariant();
            var parts = normalized.Split('/');
            var name = parts.Last();
            return parts.Any(Component.Contains) || Basename.Contains(name)
                || Subpath.Any(store => (normalized + "/").Contains(store))
                || PathEnding.Any(store => normalized.EndsWith(store, StringComparison.Ordinal))
                || BasenamePattern.Any(pattern => Regex.IsMatch(name, pattern));
        }

        // Capture every member before decoding. JavaScriptSerializer alone accepts non-JSON and collapses duplicates.
        private const string UnicodeEscape = @"u(?i:d[89ab][0-9a-f]{2}\\ud[c-f][0-9a-f]{2}|(?!d[89a-f])[0-9a-f]{4})";
        private const string Quoted = @"""(?:[^""\\\x00-\x1f]|\\(?:[""\\/bfnrt]|" + UnicodeEscape + @"))*""";
        private const string Space = @"[ \t\r\n]*";
        private const string Member = "(?<key>" + Quoted + ")" + Space + ":" + Space +
            "(?<value>" + Quoted + @"|-?(?:0|[1-9][0-9]*)|true|false)" + Space;
        private static readonly Regex FlatObject = new Regex(@"\A" + Space + @"\{" + Space + Member +
            "(?:," + Space + Member + ")*}" + Space + @"\z");

        internal static bool TryObject(string json, out Dictionary<string, object> fields)
        {
            fields = new Dictionary<string, object>(StringComparer.Ordinal);
            if (json == null || json.Length > 2048) return false;
            try
            {
                if (Utf8.GetByteCount(json) > 2048) return false;
                var match = FlatObject.Match(json);
                if (!match.Success) return false;
                var serializer = new JavaScriptSerializer();
                var keys = match.Groups["key"].Captures;
                var values = match.Groups["value"].Captures;
                for (int i = 0; i < keys.Count; i++)
                {
                    var key = serializer.Deserialize<string>(keys[i].Value);
                    if (fields.ContainsKey(key)) return false;
                    var value = values[i].Value;
                    if (value[0] == '"') fields.Add(key, serializer.Deserialize<string>(value));
                    else if (value == "true" || value == "false") fields.Add(key, value == "true");
                    else if (long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n))
                        fields.Add(key, n);
                    else return false;
                }
                return true;
            }
            catch (ArgumentException) { return false; }
        }

        private static bool Header(string json, int count, out Dictionary<string, object> p) =>
            TryObject(json, out p) && p.Count == count && p.TryGetValue("v", out var v) && Equals(v, 1L)
            && p.TryGetValue("transfer", out var id) && id is long n && n >= 1 && n <= uint.MaxValue;

        internal static bool TryParsePush(string json, out PushRequest request) => TryParsePush(json, out request, out _);

        internal static bool TryParsePush(string json, out PushRequest request, out string reason)
        {
            request = null;
            reason = "write_failed";
            if (!Header(json, 5, out var p) || !p.TryGetValue("name", out var file) || !(file is string name)
                || CleanName(name, true) != name || !p.TryGetValue("sha256", out var digest) || !(digest is string sha)
                || !Regex.IsMatch(sha, @"\A[0-9a-f]{64}\z") || !p.TryGetValue("bytes", out var size) || !(size is long bytes))
                return false;
            if (bytes < 0 || bytes > MaxBytes) { reason = "too_large"; return false; }
            request = new PushRequest { Name = name, Bytes = bytes, Sha256 = sha };
            return true;
        }

        internal static bool TryParsePull(string json, out PullRequest request)
        {
            request = null;
            if (!Header(json, 4, out var p) || !p.TryGetValue("max_bytes", out var max) || !Equals(max, MaxBytes)
                || !p.TryGetValue("path", out var file) || !(file is string path) || !IsPullPath(path) || IsCredentialStore(path))
                return false;
            request = new PullRequest { Path = path };
            return true;
        }

        internal static string SuccessPush(long bytes, string sha, string name) =>
            new JavaScriptSerializer().Serialize(new { ok = true, bytes, sha256 = sha, saved_as = SendDir + "\\" + name });
        internal static string SuccessPull(long bytes, string sha, string name) =>
            new JavaScriptSerializer().Serialize(new { ok = true, bytes, sha256 = sha, name });
        internal static string Failure(string reason) =>
            new JavaScriptSerializer().Serialize(new { ok = false, reason = Reasons.Contains(reason) ? reason : "write_failed" });
    }
}
