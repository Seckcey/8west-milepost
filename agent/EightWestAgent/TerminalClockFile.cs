using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using EightWest.Endpoint;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    internal interface ITerminalClockFile
    {
        string Read();
        bool IsMissing();
        void Write(string value, bool replace);
    }

    internal sealed class TerminalClockFile : ITerminalClockFile
    {
        private readonly string _path;
        private readonly SecurityIdentifier _testOwner;

        internal TerminalClockFile(string directory, bool testDirectory = false)
        {
            _path = Path.Combine(directory, "terminal-clock.json");
            if (testDirectory)
                using (var identity = WindowsIdentity.GetCurrent()) _testOwner = identity.User;
        }

        internal static string ReadBootIdentity()
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var agent = machine.OpenSubKey(AgentRegistryAcl.KeyPath, writable: true))
            using (var key = agent?.CreateSubKey("TerminalClock", RegistryKeyPermissionCheck.ReadWriteSubTree,
                RegistryOptions.Volatile, AgentRegistryAcl.BuildMachineOnly()))
            {
                if (key == null) return null;
                var rules = AgentRegistryAcl.ReadRules(key, out var isProtected);
                var owner = key.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)).Value;
                if (!AgentRegistryAcl.IsMachineOnly(isProtected, rules)
                    || (owner != AgentRegistryAcl.LocalSystemSid && owner != AgentRegistryAcl.AdministratorsSid))
                    return null;
                var value = key.GetValue("Boot", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (value == null)
                {
                    var bytes = new byte[16];
                    using (var random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
                    key.SetValue("Boot", bytes, RegistryValueKind.Binary);
                    value = key.GetValue("Boot", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                }
                return value is byte[] id && id.Length == 16 ? new Guid(id).ToString("N") : null;
            }
        }

        internal static bool AcceptsDirectory(RawSecurityDescriptor security) =>
            security.Owner?.Value == AgentRegistryAcl.LocalSystemSid
                && MachineOnly(security, AceFlags.ContainerInherit | AceFlags.ObjectInherit, null);

        internal static bool Accepts(FileAttributes attributes, RawSecurityDescriptor security, string testOwner = null) =>
            (attributes & (FileAttributes.Directory | FileAttributes.Device | FileAttributes.ReparsePoint)) == 0
                && MachineOnly(security, AceFlags.None, testOwner);

        private static bool MachineOnly(RawSecurityDescriptor security, AceFlags flags, string testOwner)
        {
            if ((security.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0
                || security.DiscretionaryAcl == null) return false;
            var expected = new HashSet<string> { AgentRegistryAcl.LocalSystemSid, AgentRegistryAcl.AdministratorsSid };
            if (testOwner != null) expected.Add(testOwner);
            if (!expected.Contains(security.Owner?.Value)) return false;
            foreach (GenericAce entry in security.DiscretionaryAcl)
                if (!(entry is CommonAce ace) || ace.IsCallback || ace.AceFlags != flags
                    || ace.AceQualifier != AceQualifier.AccessAllowed || ace.AccessMask != (int)FileSystemRights.FullControl
                    || !expected.Remove(ace.SecurityIdentifier.Value)) return false;
            return expected.Count == 0;
        }

        private ModuleDirectories HoldParents()
        {
            var held = new ModuleDirectories();
            try
            {
                var parents = new Stack<string>();
                for (var dir = Directory.GetParent(_path); dir != null; dir = dir.Parent)
                {
                    parents.Push(dir.FullName);
                    // The harness owns only its temporary directory.
                    if (_testOwner != null) break;
                }
                while (parents.Count != 0)
                {
                    var handle = ModuleImage.HoldDirectory(parents.Pop(), true);
                    held.Handles.Add(handle);
                    // Worker secures the vendor and agent directories before realtime starts.
                    if (_testOwner == null && parents.Count < 2 && !AcceptsDirectory(ModuleImage.ReadSecurity(handle)))
                        throw new UnauthorizedAccessException();
                }
                return held;
            }
            catch { held.Dispose(); throw; }
        }

        public bool IsMissing()
        {
            using (HoldParents())
            {
                try { File.GetAttributes(_path); return false; }
                catch (FileNotFoundException) { return true; }
            }
        }

        public string Read()
        {
            using (HoldParents())
            {
                SafeFileHandle handle;
                try { handle = ModuleImage.OpenEntry(_path, false, 0x80000000, 1); }
                catch (FileNotFoundException) { return null; }
                catch (IOException ex) when (ex.InnerException is Win32Exception error && error.NativeErrorCode == 5)
                { throw new InvalidDataException("Clock file access denied.", ex); }
                using (handle)
                {
                    var info = ModuleImage.Inspect(handle);
                    if (info.Links != 1 || info.SizeHigh != 0 || info.SizeLow > 4096
                        || !Accepts(info.Attributes, ModuleImage.ReadSecurity(handle), _testOwner?.Value))
                        throw new InvalidDataException();
                    using (var stream = new FileStream(handle, FileAccess.Read))
                    using (var reader = new StreamReader(stream, new UTF8Encoding(false, true), false))
                        return reader.ReadToEnd();
                }
            }
        }

        public void Write(string value, bool replace)
        {
            var security = AgentState.TerminalStateFileSecurity();
            if (_testOwner != null)
                security.AddAccessRule(new FileSystemAccessRule(_testOwner, FileSystemRights.FullControl, AccessControlType.Allow));
            using (HoldParents())
            {
                var temp = _path + ".tmp." + Guid.NewGuid().ToString("N");
                try
                {
                    using (var stream = new FileStream(temp, FileMode.CreateNew, FileSystemRights.Write,
                        FileShare.None, 4096, FileOptions.WriteThrough, security))
                    {
                        var bytes = Encoding.UTF8.GetBytes(value);
                        stream.Write(bytes, 0, bytes.Length);
                        stream.Flush(true);
                    }
                    if (replace)
                    {
                        try { File.Replace(temp, _path, null); }
                        catch (FileNotFoundException) { File.Move(temp, _path); }
                    }
                    else File.Move(temp, _path);
                }
                finally { try { File.Delete(temp); } catch { } }
            }
        }
    }
}
