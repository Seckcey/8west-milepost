using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace EightWest.Desktop
{
    public sealed class ShellParameter { public string name { get; set; } public string[] values { get; set; } }
    public sealed class ShellStage { public string command { get; set; } public ShellParameter[] parameters { get; set; } }
    public sealed class ShellCommand
    {
        public int policy_version { get; set; }
        public string action_id { get; set; }
        public string run_id { get; set; }
        public string session_id { get; set; }
        public string mode { get; set; }
        public ShellStage[] plan { get; set; }
        public string script { get; set; }
        public string effect { get; set; }
        public string fingerprint { get; set; }
        public int timeout_seconds { get; set; }
        public int output_limit { get; set; }
        public long expires_at { get; set; }
        public bool approval_required { get; set; }
        internal ShellDeadline Deadline { get; set; }
    }
    public sealed class ShellResult
    {
        public string state { get; set; }
        public string stdout { get; set; } = "";
        public string stderr { get; set; } = "";
        public int? exit_code { get; set; }
        public int duration_ms { get; set; }
        public bool truncated { get; set; }
    }
    // The endpoint independently validates and compiles the same closed command grammar.
    // It never interprets a model's claim that arbitrary PowerShell is read-only.
    public sealed class ShellPolicy
    {
        public const int Version = 1, OutputLimit = 16384;
        private readonly Dictionary<string, object> catalog;
        public ShellPolicy(string json) { catalog = Map(new JavaScriptSerializer().DeserializeObject(json)); }
        public static ShellPolicy Load()
        {
            using (var stream = typeof(ShellPolicy).Assembly.GetManifestResourceStream("EightWest.Desktop.ShellPolicy.json"))
            using (var reader = new StreamReader(stream ?? throw new InvalidOperationException("shell_policy_unavailable")))
                return new ShellPolicy(reader.ReadToEnd());
        }
        private static Dictionary<string, object> Map(object value) => value as Dictionary<string, object> ?? throw new InvalidOperationException("invalid_pipeline");
        private string[] List(string key) => ((object[])catalog[key]).Cast<string>().ToArray();
        public string Compile(ShellStage[] plan)
        {
            if (plan == null || plan.Length < 1 || plan.Length > 6) throw new InvalidOperationException("invalid_pipeline");
            var commands = Map(catalog["commands"]); var pipeline = new List<string>();
            for (var index = 0; index < plan.Length; index++)
            {
                var stage = plan[index];
                if (stage == null || stage.command == null || !commands.ContainsKey(stage.command) || stage.parameters == null || stage.parameters.Length > 12)
                    throw new InvalidOperationException("invalid_pipeline");
                var definition = Map(commands[stage.command]); var parameters = Map(definition["parameters"]);
                if ((bool)definition["source"] != (index == 0)) throw new InvalidOperationException("unsupported_command");
                var seen = new HashSet<string>(StringComparer.Ordinal); var text = (string)definition["module"] + "\\" + stage.command;
                foreach (var parameter in stage.parameters)
                {
                    if (parameter == null || parameter.name == null || !seen.Add(parameter.name) || !parameters.ContainsKey(parameter.name) || parameter.values == null)
                        throw new InvalidOperationException("invalid_parameter");
                    var type = (string)parameters[parameter.name]; var values = parameter.values;
                    if (type == "switch" ? values.Length != 0 : values.Length < 1 || values.Length > 20)
                        throw new InvalidOperationException("invalid_parameter");
                    if (!new[] { "names", "ids", "properties", "switch" }.Contains(type) && values.Length != 1) throw new InvalidOperationException("invalid_parameter");
                    foreach (var value in values)
                    {
                        if (value == null || Encoding.UTF8.GetByteCount(value) > 200 || !Regex.IsMatch(value, @"\A[\x20-\x7E]*\z") || !Value(type, value))
                            throw new InvalidOperationException("unsupported_value");
                    }
                    text += " -" + parameter.name;
                    if (values.Length > 0) text += " " + string.Join(",", values.Select(v => "'" + v.Replace("'", "''") + "'"));
                }
                if (definition.TryGetValue("required", out var required) && ((object[])required).Cast<string>().Any(p => !seen.Contains(p)))
                    throw new InvalidOperationException("missing_parameter");
                if (stage.command == "Where-Object" && seen.Intersect(new[] { "EQ", "NE", "GT", "GE", "LT", "LE", "Like", "NotLike" }).Count() != 1)
                    throw new InvalidOperationException("invalid_comparison");
                pipeline.Add(text);
            }
            return "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " + string.Join(" | ", pipeline)
                + " | Microsoft.PowerShell.Utility\\Select-Object -First 100 | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress";
        }
        private bool Value(string type, string value)
        {
            switch (type)
            {
                case "names": case "literal": return !string.IsNullOrWhiteSpace(value);
                case "property": case "properties": return Regex.IsMatch(value, @"\A[A-Za-z][A-Za-z0-9_]{0,63}\z");
                case "ids": return Regex.IsMatch(value, @"\A[0-9]{1,9}\z");
                case "count": return Regex.IsMatch(value, @"\A[0-9]{1,3}\z") && int.Parse(value) >= 1 && int.Parse(value) <= 100;
                case "drive": return Regex.IsMatch(value, @"\A[A-Za-z]\z");
                case "cim_class": return List("cim_classes").Contains(value);
                case "event_log": return List("event_logs").Contains(value);
                case "event_xpath": return (value.StartsWith("*", StringComparison.Ordinal) || value.StartsWith("Event", StringComparison.Ordinal))
                    && !Regex.IsMatch(value, @"<[A-Za-z_:!?/]");
                case "tcp_state": return List("tcp_states").Contains(value);
                default: return false;
            }
        }
        public void Validate(ShellCommand command, long now)
        {
            if (command == null || command.policy_version != Version || !DesktopContract.IsId(command.action_id)
                || !DesktopContract.IsId(command.run_id) || !DesktopContract.IsId(command.session_id)
                || command.timeout_seconds != 30 || command.output_limit != OutputLimit
                || string.IsNullOrWhiteSpace(command.effect) || Encoding.UTF8.GetByteCount(command.effect) > 600
                || string.IsNullOrWhiteSpace(command.script) || Encoding.UTF8.GetByteCount(command.script) > 8192
                || command.fingerprint != DesktopContract.Hash(command.script)) throw new InvalidOperationException("invalid_shell");
            if(command.Deadline!=null)command.Deadline.Require(command.expires_at);
            else if(command.expires_at<=now || command.expires_at>now+180)throw new InvalidOperationException("invalid_shell");
            if (command.mode == "inspect")
            { if (Compile(command.plan) != command.script) throw new InvalidOperationException("invalid_pipeline"); }
            else if (command.mode != "script" || command.plan != null || !command.approval_required || Encoding.UTF8.GetByteCount(command.script) > 6000)
                throw new InvalidOperationException("approval_required");
        }
        public static string Scrub(string value)
        {
            value = Regex.Replace(value, @"-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)", "[redacted private key]", RegexOptions.Singleline);
            value = Regex.Replace(value, @"\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b", "[redacted credential]");
            value = Regex.Replace(value, @"\b(password|passwd|api[_ -]?key|access[_ -]?token|authorization|client[_ -]?secret)\s*[:=]\s*[^\r\n]+", "$1=[redacted]", RegexOptions.IgnoreCase);
            // Bound UTF-8 bytes without quadratic copying or a split surrogate pair.
            var low = 0; var high = value.Length;
            while (low < high) {
                var middle = low + (high - low + 1) / 2;
                if (Encoding.UTF8.GetByteCount(value.Substring(0, middle)) <= OutputLimit) low = middle;
                else high = middle - 1;
            }
            if (low > 0 && char.IsHighSurrogate(value[low - 1])) low--;
            return value.Substring(0, low);
        }
    }
}
