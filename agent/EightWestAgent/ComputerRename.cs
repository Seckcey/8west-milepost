using System;
using System.Collections.Generic;
using System.Management;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace EightWest.Agent
{
    internal static class ComputerRename
    {
        // Validate the proposed name against the current Windows computer name.
        internal static bool TryValidateName(string name, string current, out string reason)
        {
            reason = "Use 1 to 15 letters, numbers or hyphens. The name cannot be all numbers or start or end with a hyphen.";
            if (string.IsNullOrEmpty(name) || name.Length > 15 || name[0] == '-' || name[name.Length - 1] == '-'
                || !Regex.IsMatch(name, @"\A[A-Za-z0-9-]+\z") || Regex.IsMatch(name, @"\A[0-9]+\z"))
                return false;
            if (string.Equals(name, current, StringComparison.OrdinalIgnoreCase))
            {
                reason = "Choose a different computer name.";
                return false;
            }
            reason = null;
            return true;
        }

        // Execute one rename through the injected call without restarting the computer.
        internal static JobResult Run(string payloadJson, string account, string password,
            Func<string, string, string, uint> rename, Func<string> currentName)
        {
            try
            {
                var job = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(payloadJson);
                if (job == null || job.Count != 2 || !job.TryGetValue("new_name", out var value)
                    || !(value is string name) || !job.TryGetValue("domain", out var joined) || !(joined is bool domain))
                    return Failure("The rename request is invalid.");
                if (!TryValidateName(name, currentName(), out var reason)) return Failure(reason);
                if (domain && (string.IsNullOrEmpty(account) || string.IsNullOrEmpty(password)))
                    return Failure("The domain account and password are required.");

                uint code = rename(name, domain ? password : null, domain ? account : null);
                return new JobResult
                {
                    Success = code == 0,
                    ExitCode = unchecked((int)code),
                    Output = code == 0 ? $"Renamed to {name}. It takes effect at the next restart." : Describe(code)
                };
            }
            catch (Exception ex)
            {
                // Neither the WMI message nor its inner exception is safe to forward.
                return Failure("The computer could not be renamed. " + ex.GetType().Name + ".");
            }
            finally { password = account = null; }
        }

        private static JobResult Failure(string reason) =>
            new JobResult { Success = false, ExitCode = 0, Output = reason };

        // Describe a WMI return code without including credentials.
        internal static string Describe(uint code)
        {
            switch (code)
            {
                case 5: return "Access was denied. The account may not be allowed to rename computers in this domain.";
                case 1326: return "The domain account or password was not accepted.";
                case 52:
                case 2224: return $"That computer name is already in use. Windows code {code}.";
                case 1355: return $"The domain controller could not be reached. Windows code {code}.";
                default: return $"The computer could not be renamed. Windows code {code}.";
            }
        }

        // Supply the three named WMI parameters directly to the local computer.
        internal static uint WmiRename(string newName, string password, string account)
        {
            using (var query = new ManagementObjectSearcher("SELECT * FROM Win32_ComputerSystem"))
            using (var systems = query.Get())
            {
                foreach (ManagementObject system in systems)
                using (system)
                using (var input = system.GetMethodParameters("Rename"))
                {
                    input["Name"] = newName;
                    input["Password"] = password;
                    input["UserName"] = account;
                    using (var output = system.InvokeMethod("Rename", input, null))
                    {
                        if (output?["ReturnValue"] is uint code) return code;
                        throw new InvalidOperationException("Windows returned no rename status.");
                    }
                }
            }
            throw new InvalidOperationException("Windows computer information is unavailable.");
        }
    }
}
