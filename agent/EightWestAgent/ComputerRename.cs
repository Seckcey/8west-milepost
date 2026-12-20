using System;

namespace EightWest.Agent
{
    internal static class ComputerRename
    {
        // Validate the proposed name against the current Windows computer name.
        internal static bool TryValidateName(string name, string current, out string reason)
        {
            throw new NotImplementedException("TryValidateName");
        }

        // Execute one rename through the injected call without restarting the computer.
        internal static JobResult Run(string payloadJson, string account, string password,
            Func<string, string, string, uint> rename, Func<string> currentName)
        {
            throw new NotImplementedException("Run");
        }

        // Describe a WMI return code without including credentials.
        internal static string Describe(uint code)
        {
            throw new NotImplementedException("Describe");
        }

        // Call Win32_ComputerSystem.Rename in process.
        internal static uint WmiRename(string newName, string password, string account)
        {
            throw new NotImplementedException("WmiRename");
        }
    }
}
