using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace EightWest.Agent
{
    /// <summary>Pure ACL fact used by production policy checks and the assertion harness.</summary>
    public sealed class StagingAclRule
    {
        public string Sid { get; set; } = "";
        public FileSystemRights Rights { get; set; }
        public AccessControlType AccessType { get; set; }
        public InheritanceFlags Inheritance { get; set; }
        public PropagationFlags Propagation { get; set; }
        public bool IsInherited { get; set; }
    }

    /// <summary>
    /// Produces unpredictable installer staging paths below an ACL-protected ProgramData
    /// directory and revalidates every launch path immediately before SYSTEM executes it.
    /// The service fails closed when the complete path cannot be proven machine-controlled;
    /// it never falls back to a user-writable executable location.
    /// </summary>
    public static class ProtectedRuntimeStaging
    {
        public const string LocalSystemSid = "S-1-5-18";
        public const string AdministratorsSid = "S-1-5-32-544";
        public const string TrustedInstallerSid =
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        public const string CreatorOwnerSid = "S-1-3-0";

        // Native ACLs can retain GENERIC_* bits rather than expanding them into the
        // FileSystemRights enum. ProgramData's standard CREATOR OWNER ACE is one example.
        private const uint GenericAllRight = 0x10000000U;
        private const uint GenericWriteRight = 0x40000000U;

        private const FileSystemRights DangerousUntrustedRights =
            FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.Delete
            | FileSystemRights.ChangePermissions
            | FileSystemRights.TakeOwnership;

        private const FileSystemRights UnsafeUntrustedFileRights =
            FileSystemRights.WriteData
            | FileSystemRights.AppendData
            | FileSystemRights.WriteExtendedAttributes
            | FileSystemRights.WriteAttributes
            | FileSystemRights.Delete
            | FileSystemRights.ChangePermissions
            | FileSystemRights.TakeOwnership;

        // Assertion-harness seam. Null in production. The override skips owner/DACL checks only
        // inside its exact root; containment plus the full no-reparse chain and launch-file type
        // checks still run. Tests must reset this in finally.
        public static string RootDirectoryOverrideForTests;

        private static string ProgramDataRoot => Path.GetFullPath(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

        private static string ProductionRoot => ManagedDirectoryOrder(ProgramDataRoot)[2];

        public static string CreateFilePath(string prefix, string extension)
        {
            if (!IsSafePart(prefix, allowLeadingDot: false))
                throw new ArgumentException("Unsafe staging filename prefix.", nameof(prefix));
            if (!IsSafePart(extension, allowLeadingDot: true) || extension[0] != '.')
                throw new ArgumentException("Unsafe staging filename extension.", nameof(extension));

            var testRoot = RootDirectoryOverrideForTests;
            string root;
            if (testRoot != null)
            {
                root = Path.GetFullPath(testRoot);
                Directory.CreateDirectory(root);
                string reason;
                if (!TryValidateNoReparseDirectoryChain(root, out reason))
                    throw new InvalidOperationException("Test staging root is unsafe: " + reason);
            }
            else
            {
                root = PrepareProductionHierarchy();
            }

            var candidate = Path.GetFullPath(Path.Combine(root,
                prefix + "-" + Guid.NewGuid().ToString("N") + extension));
            if (!IsPathContained(root, candidate, allowRoot: false)
                || !string.Equals(Path.GetDirectoryName(candidate),
                    root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Executable staging path escaped its protected root.");
            return candidate;
        }

        /// <summary>
        /// Immediate Process.Start boundary. Production validates either the exact protected
        /// staging hierarchy or every regular/trusted component of a direct MSI/legacy bundled
        /// path (for example Program Files or Program Files (x86)), plus the executable itself.
        /// </summary>
        public static bool TryValidateLaunchPathForExecution(string filePath, out string reason)
        {
            reason = "unknown";
            string fullPath;
            try { fullPath = Path.GetFullPath(filePath ?? ""); }
            catch { reason = "path_unparseable"; return false; }
            if (!IsLocalDrivePath(fullPath))
            {
                reason = "path_not_local_drive";
                return false;
            }

            var testRoot = RootDirectoryOverrideForTests;
            if (testRoot != null)
            {
                string root;
                try { root = Path.GetFullPath(testRoot); }
                catch { reason = "test_root_unparseable"; return false; }
                if (!IsPathContained(root, fullPath, allowRoot: false)
                    || !string.Equals(Path.GetDirectoryName(fullPath),
                        root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                        StringComparison.OrdinalIgnoreCase))
                {
                    reason = "test_override_escape";
                    return false;
                }
                if (!TryValidateNoReparseDirectoryChain(root, out reason)) return false;
                return TryValidateRegularFile(fullPath, requireMachinePolicy: false, out reason);
            }

            if (IsPathContained(ProductionRoot, fullPath, allowRoot: false))
            {
                if (!string.Equals(Path.GetDirectoryName(fullPath), ProductionRoot,
                        StringComparison.OrdinalIgnoreCase))
                {
                    reason = "staging_file_not_direct_child";
                    return false;
                }
                if (!TryValidateGenericDirectoryChain(ProgramDataRoot, out reason)) return false;
                foreach (var directory in ManagedDirectoryOrder(ProgramDataRoot))
                {
                    if (!TryReadDirectoryPolicy(directory, out var owner, out var rules,
                            out var accessRulesProtected, out reason)
                        || !IsExactManagedDirectoryPolicy(accessRulesProtected, owner, rules))
                    {
                        if (reason == "ok") reason = "managed_directory_acl_not_exact";
                        return false;
                    }
                }
                return TryValidateRegularFile(fullPath, requireMachinePolicy: true, out reason);
            }

            // The downloaded module lives below the protected Agent directory. Check
            // the complete drive-root -> parent chain so a safe file below a replaceable ancestor
            // can never be executed as SYSTEM.
            var parent = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrEmpty(parent)
                || !TryValidateGenericDirectoryChain(parent, out reason)) return false;
            return TryValidateRegularFile(fullPath, requireMachinePolicy: true, out reason);
        }

        /// <summary>Pure: trusted principals permitted to own machine executable paths.</summary>
        public static bool IsTrustedMachineOwner(string sid)
            => EightWest.Endpoint.ModuleStore.MachineOwner(sid);

        /// <summary>
        /// Pure: conservative DACL policy. Normal untrusted create/read/write bits are allowed on
        /// ProgramData, but an applicable Allow granting delete-child/delete/WRITE_DAC/WRITE_OWNER
        /// makes a path replaceable and therefore unsafe. Inherit-only ACEs do not apply to the
        /// object currently being validated.
        /// </summary>
        public static bool HasDangerousUntrustedAccess(IEnumerable<StagingAclRule> rules)
        {
            if (rules == null) return true;
            foreach (var rule in rules)
            {
                if (rule == null) return true;
                if (rule.AccessType != AccessControlType.Allow) continue;
                if ((rule.Propagation & PropagationFlags.InheritOnly) != 0) continue;
                if (IsTrustedMachineOwner(rule.Sid)) continue;
                if (HasRawRights(rule.Rights, DangerousUntrustedRights, GenericAllRight)) return true;
            }
            return false;
        }

        /// <summary>
        /// Pure file policy. Unlike the ancestor-directory policy, any applicable untrusted
        /// write/append/metadata-write right is unsafe because it can mutate the already
        /// hash/signature-validated executable in place without replacing or deleting it.
        /// </summary>
        public static bool HasUnsafeUntrustedFileAccess(IEnumerable<StagingAclRule> rules)
        {
            if (rules == null) return true;
            foreach (var rule in rules)
            {
                if (rule == null) return true;
                if (rule.AccessType != AccessControlType.Allow) continue;
                if ((rule.Propagation & PropagationFlags.InheritOnly) != 0) continue;
                if (IsTrustedMachineOwner(rule.Sid)) continue;
                if (HasRawRights(rule.Rights, UnsafeUntrustedFileRights,
                        GenericAllRight | GenericWriteRight)) return true;
            }
            return false;
        }

        /// <summary>
        /// Pure unmanaged-base policy for the next directory child. Inherit-only ACEs do not
        /// apply to ProgramData itself, but a ContainerInherit ACE becomes effective on the
        /// freshly created vendor directory and could yield a dangerous pre-opened handle before
        /// its final ACL is installed. CREATOR OWNER is resolved as the actual child creator;
        /// production creates the child as LocalSystem, matching standard ProgramData defaults.
        /// </summary>
        public static bool HasDangerousUntrustedAccessOnNewDirectoryChild(
            IEnumerable<StagingAclRule> rules, string childCreatorSid)
        {
            if (rules == null || !IsTrustedMachineOwner(childCreatorSid)) return true;
            foreach (var rule in rules)
            {
                if (rule == null) return true;
                if (rule.AccessType != AccessControlType.Allow) continue;
                if ((rule.Inheritance & InheritanceFlags.ContainerInherit) == 0) continue;

                var effectiveSid = string.Equals(rule.Sid, CreatorOwnerSid,
                    StringComparison.OrdinalIgnoreCase) ? childCreatorSid : rule.Sid;
                if (IsTrustedMachineOwner(effectiveSid)) continue;
                if (HasRawRights(rule.Rights, DangerousUntrustedRights, GenericAllRight))
                    return true;
            }
            return false;
        }

        /// <summary>Pure combined policy for creating one managed directory below an unmanaged base.</summary>
        public static bool IsSafeUnmanagedBaseForManagedChild(bool isDirectory, bool isReparsePoint,
            string ownerSid, IEnumerable<StagingAclRule> rules, string childCreatorSid)
            => IsAdoptableDirectoryPolicy(isDirectory, isReparsePoint, ownerSid, rules)
                && !HasDangerousUntrustedAccessOnNewDirectoryChild(rules, childCreatorSid);

        /// <summary>Pure base/preplant policy used before any existing directory is adopted.</summary>
        public static bool IsAdoptableDirectoryPolicy(bool isDirectory, bool isReparsePoint,
            string ownerSid, IEnumerable<StagingAclRule> rules)
            => isDirectory && !isReparsePoint && IsTrustedMachineOwner(ownerSid)
                && !HasDangerousUntrustedAccess(rules);

        /// <summary>Pure exact policy installed on 8WestIT -> Agent -> staging, in that order.</summary>
        public static bool IsExactManagedDirectoryPolicy(bool accessRulesProtected,
            string ownerSid, IEnumerable<StagingAclRule> rules)
        {
            if (!accessRulesProtected
                || !string.Equals(ownerSid, LocalSystemSid, StringComparison.OrdinalIgnoreCase)
                || rules == null) return false;

            var systemSeen = false;
            var administratorsSeen = false;
            var count = 0;
            foreach (var rule in rules)
            {
                if (rule == null) return false;
                count++;
                if (rule.IsInherited || rule.AccessType != AccessControlType.Allow
                    || rule.Rights != FileSystemRights.FullControl
                    || rule.Inheritance != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit)
                    || rule.Propagation != PropagationFlags.None)
                    return false;
                if (string.Equals(rule.Sid, LocalSystemSid, StringComparison.OrdinalIgnoreCase))
                {
                    if (systemSeen) return false;
                    systemSeen = true;
                }
                else if (string.Equals(rule.Sid, AdministratorsSid, StringComparison.OrdinalIgnoreCase))
                {
                    if (administratorsSeen) return false;
                    administratorsSeen = true;
                }
                else return false;
            }
            return count == 2 && systemSeen && administratorsSeen;
        }

        /// <summary>Pure deterministic adoption order; callers secure each parent before its child.</summary>
        public static string[] ManagedDirectoryOrder(string programData)
        {
            var root = Path.GetFullPath(programData ?? "");
            var vendor = Path.Combine(root, "8WestIT");
            var agent = Path.Combine(vendor, "Agent");
            return new[] { vendor, agent, Path.Combine(agent, "staging") };
        }

        /// <summary>Pure Windows path-containment seam (separator-boundary and case aware).</summary>
        public static bool IsPathContained(string root, string candidate, bool allowRoot)
        {
            try
            {
                var fullRoot = Path.GetFullPath(root ?? "")
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                var fullCandidate = Path.GetFullPath(candidate ?? "")
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                if (allowRoot && string.Equals(fullRoot, fullCandidate,
                        StringComparison.OrdinalIgnoreCase)) return true;
                return fullCandidate.StartsWith(fullRoot + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        private static string PrepareProductionHierarchy()
        {
            string reason;
            if (!TryValidateGenericDirectoryChain(ProgramDataRoot, out reason))
                throw new InvalidOperationException("ProgramData path is unsafe: " + reason);
            if (!TryValidateUnmanagedBaseForManagedChild(ProgramDataRoot, out reason))
                throw new InvalidOperationException("ProgramData child policy is unsafe: " + reason);

            foreach (var directory in ManagedDirectoryOrder(ProgramDataRoot))
                SecureManagedDirectory(directory);
            return ProductionRoot;
        }

        /// <summary>
        /// Make %ProgramData%\8WestIT and %ProgramData%\8WestIT\Agent machine-only (the exact policy
        /// the staging path installs: owner SYSTEM, protected DACL, SYSTEM + Administrators full
        /// control) and verify it. Never throws. Returns false with a short reason when the folders
        /// cannot be adopted or verified. Under a test override nothing on the real machine is touched.
        /// </summary>
        public static bool TrySecureAgentDataDirectories(out string reason)
        {
            if (RootDirectoryOverrideForTests != null || AgentState.StorageDirectoryOverrideForTests != null)
            {
                reason = "test_override";
                return true;
            }
            try
            {
                if (!TryValidateGenericDirectoryChain(ProgramDataRoot, out reason))
                { reason = "programdata_unsafe:" + reason; return false; }
                if (!TryValidateUnmanagedBaseForManagedChild(ProgramDataRoot, out reason))
                { reason = "programdata_policy_unsafe:" + reason; return false; }
                var order = ManagedDirectoryOrder(ProgramDataRoot);
                SecureManagedDirectory(order[0]);   // 8WestIT
                SecureManagedDirectory(order[1]);   // 8WestIT\Agent
                reason = "ok";
                return true;
            }
            catch (Exception ex)
            {
                reason = "failed:" + RuntimeDiagnostics.SafeToken(ex.Message, 80);
                return false;
            }
        }

        private static void SecureManagedDirectory(string directory)
        {
            if (File.Exists(directory))
                throw new InvalidOperationException("Managed staging path is not a directory.");
            Directory.CreateDirectory(directory);

            string reason;
            if (!TryReadDirectoryPolicy(directory, out var owner, out var rules,
                    out var ignoredProtection, out reason)
                || !IsAdoptableDirectoryPolicyWithReason(owner, rules, out reason))
                throw new InvalidOperationException("Managed staging preplant refused: " + reason);

            // SetAccessControl updates only the directory security descriptor; existing logs,
            // state, cached installers, and other children are preserved.
            Directory.SetAccessControl(directory, BuildMachineOnlyAcl());

            if (!TryReadDirectoryPolicy(directory, out owner, out rules,
                    out var accessRulesProtected, out reason))
                throw new InvalidOperationException("Managed staging ACL verification failed: " + reason);
            if (!IsExactManagedDirectoryPolicy(accessRulesProtected, owner, rules))
                throw new InvalidOperationException(
                    "Managed staging ACL verification failed: managed_directory_acl_not_exact");
        }

        private static DirectorySecurity BuildMachineOnlyAcl(string owner = LocalSystemSid)
        {
            var system = new SecurityIdentifier(owner);
            var administrators = new SecurityIdentifier(AdministratorsSid);
            var inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.SetOwner(system);
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl,
                inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl,
                inheritance, PropagationFlags.None, AccessControlType.Allow));
            return security;
        }

        internal static bool CanAdoptTransferDirectory(bool protectedAcl, string owner, IEnumerable<StagingAclRule> rules,
            IEnumerable<string> childOwners)
        {
            if (childOwners == null || !IsExactManagedDirectoryPolicy(protectedAcl, owner, rules)) return false;
            foreach (var child in childOwners)
                if (child != LocalSystemSid && child != AdministratorsSid) return false;
            return true;
        }

        internal sealed class ManagedDirectoryChain : IDisposable
        {
            [field: ThreadStatic] internal static Action<FileFacts, bool> OpenedForTests { get; set; }
            internal string Path { get; private set; }
            internal bool Created { get; private set; }
            internal FileFacts Identity { get; private set; }
            private readonly List<SafeFileHandle> _held = new List<SafeFileHandle>();
            private readonly string _owner;
            private bool _checkFiles;

            internal ManagedDirectoryChain(string owner) { _owner = owner; }

            internal void Secure(string path)
            {
                try
                {
                    var policy = BuildMachineOnlyAcl(_owner);
                    var handle = FileTransferFolder.OpenDirectory(path, policy.GetSecurityDescriptorBinaryForm(), out bool created);
                    _held.Add(handle);
                    Path = path;
                    Created = created;
                    Identity = new WindowsFileProbe().Inspect(handle);
                    if (!Identity.Disk || !string.Equals(Identity.FinalPath, path, StringComparison.OrdinalIgnoreCase)
                        || !Exact(Read(handle), false))
                        throw new InvalidOperationException("managed_directory_untrusted");
                    OpenedForTests?.Invoke(Identity, created);
                }
                catch { Log.Warn("File transfer folder is not managed."); throw; }
            }

            internal void RequireManagedFiles()
            {
                _checkFiles = true;
                Verify();
            }

            internal void Verify()
            {
                DirectorySecurity policy = null;
                try
                {
                    foreach (var handle in _held)
                    {
                        policy = Read(handle);
                        if (!Exact(policy, false)) throw new InvalidOperationException("managed_directory_changed");
                    }
                }
                catch { Log.Warn("File transfer folder policy changed."); throw; }
                if (!_checkFiles) return;
                try
                {
                    if (!Exact(policy, true)) throw new InvalidOperationException("managed_directory_entry");
                }
                catch { Log.Warn("File transfer folder has an unsafe entry."); throw; }
            }

            private static DirectorySecurity Read(SafeFileHandle handle)
            {
                var info = EightWest.Endpoint.ModuleImage.Inspect(handle);
                if ((info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                    throw new InvalidOperationException("managed_directory_reparse");
                var bytes = new byte[65536];
                if (!GetKernelObjectSecurity(handle, 5, bytes, bytes.Length, out int used) || used < 20 || used > bytes.Length)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                // GetAccessRules can omit ACE types it cannot represent.
                if (new RawSecurityDescriptor(bytes, 0).DiscretionaryAcl?.Count != 2)
                    throw new InvalidOperationException("managed_directory_untrusted");
                var policy = new DirectorySecurity();
                policy.SetSecurityDescriptorBinaryForm(bytes);
                return policy;
            }

            private IEnumerable<string> ChildOwners()
            {
                var bytes = new byte[65536];
                foreach (var entry in Directory.EnumerateFileSystemEntries(Path))
                {
                    using (var child = WindowsFileProbe.OpenFile(entry, 0x20080, FileShare.ReadWrite | FileShare.Delete,
                        FileMode.Open, WindowsFileProbe.OpenReparsePoint | WindowsFileProbe.OpenNoRecall))
                    {
                        var info = EightWest.Endpoint.ModuleImage.Inspect(child);
                        if ((info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                            throw new InvalidOperationException("managed_directory_entry");
                        if (!GetKernelObjectSecurity(child, 1, bytes, bytes.Length, out int used) || used < 20 || used > bytes.Length)
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        var owner = new RawSecurityDescriptor(bytes, 0).Owner?.Value;
                        yield return owner == _owner ? LocalSystemSid : owner;
                    }
                }
            }

            private bool Exact(DirectorySecurity policy, bool checkFiles)
            {
                var owner = policy.GetOwner(typeof(SecurityIdentifier)).Value;
                var rules = ReadRules(policy);
                if (_owner != LocalSystemSid)
                {
                    if (owner != _owner) return false;
                    owner = LocalSystemSid;
                    foreach (var rule in rules)
                        if (rule.Sid == _owner) rule.Sid = LocalSystemSid;
                }
                return CanAdoptTransferDirectory(policy.AreAccessRulesProtected, owner, rules,
                    checkFiles ? ChildOwners() : Array.Empty<string>());
            }

            public void Dispose()
            {
                for (int i = _held.Count - 1; i >= 0; i--) _held[i].Dispose();
                _held.Clear();
            }

            [DllImport("advapi32.dll", SetLastError = true)]
            private static extern bool GetKernelObjectSecurity(SafeFileHandle handle, uint sections,
                [Out] byte[] descriptor, int length, out int used);
        }

        internal static ManagedDirectoryChain SecureManagedDirectoryChain(string[] order)
        {
            var root = RootDirectoryOverrideForTests ?? ProgramDataRoot;
            string owner = LocalSystemSid;
            if (RootDirectoryOverrideForTests == null)
            {
                if (!TryValidateGenericDirectoryChain(root, out _) || !TryValidateUnmanagedBaseForManagedChild(root, out _))
                    throw new InvalidOperationException("programdata_unsafe");
            }
            else
            {
                if (!TryValidateNoReparseDirectoryChain(root, out _)) throw new InvalidOperationException("test_root_unsafe");
                using (var user = WindowsIdentity.GetCurrent()) owner = user.User.Value;
            }
            var chain = new ManagedDirectoryChain(owner);
            try
            {
                foreach (var directory in order)
                {
                    if (!string.Equals(Path.GetDirectoryName(Path.GetFullPath(directory)), chain.Path ?? root,
                            StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("managed_directory_escape");
                    chain.Secure(directory);
                }
                return chain;
            }
            catch { chain.Dispose(); throw; }
        }

        /// <summary>Where scripts wait for Windows PowerShell (ScriptFile.cs). Not the old "jobs" folder, whose rights are inherited.</summary>
        internal static string ScriptsFolder =>
            Path.Combine(ManagedDirectoryOrder(RootDirectoryOverrideForTests ?? ProgramDataRoot)[1], "scripts");

        /// <summary>That folder and the two above it, checked and held open so that none can be renamed or replaced.</summary>
        internal static ManagedDirectoryChain PrepareScripts()
        {
            var order = ManagedDirectoryOrder(RootDirectoryOverrideForTests ?? ProgramDataRoot);
            return SecureManagedDirectoryChain(new[] { order[0], order[1], ScriptsFolder });
        }

        private static bool TryValidateGenericDirectoryChain(string directory, out string reason)
        {
            reason = "path_chain_unreadable";
            var chain = BuildDirectoryChain(directory);
            if (chain.Count == 0) return false;
            foreach (var component in chain)
            {
                if (!TryReadDirectoryPolicy(component, out var owner, out var rules,
                        out var ignoredProtection, out reason)
                    || !IsAdoptableDirectoryPolicyWithReason(owner, rules, out reason)) return false;
            }
            reason = "ok";
            return true;
        }

        private static bool TryValidateNoReparseDirectoryChain(string directory, out string reason)
        {
            reason = "path_chain_unreadable";
            var chain = BuildDirectoryChain(directory);
            if (chain.Count == 0) return false;
            foreach (var component in chain)
            {
                try
                {
                    var attributes = File.GetAttributes(component);
                    if ((attributes & FileAttributes.Directory) == 0)
                    { reason = "ancestor_not_directory"; return false; }
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    { reason = "ancestor_reparse_point"; return false; }
                }
                catch { reason = "ancestor_attributes_unreadable"; return false; }
            }
            reason = "ok";
            return true;
        }

        private static bool TryReadDirectoryPolicy(string directory, out string owner,
            out List<StagingAclRule> rules, out bool accessRulesProtected, out string reason)
        {
            owner = "";
            rules = null;
            accessRulesProtected = false;
            try
            {
                var attributes = File.GetAttributes(directory);
                if ((attributes & FileAttributes.Directory) == 0)
                { reason = "not_directory"; return false; }
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                { reason = "directory_reparse_point"; return false; }
                var security = Directory.GetAccessControl(directory,
                    AccessControlSections.Owner | AccessControlSections.Access);
                owner = ((SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier))).Value;
                rules = ReadRules(security);
                accessRulesProtected = security.AreAccessRulesProtected;
                reason = "ok";
                return true;
            }
            catch { reason = "directory_policy_unreadable"; return false; }
        }

        private static bool TryValidateRegularFile(string filePath, bool requireMachinePolicy,
            out string reason)
        {
            try
            {
                var attributes = File.GetAttributes(filePath);
                if ((attributes & FileAttributes.Directory) != 0)
                { reason = "launch_path_is_directory"; return false; }
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                { reason = "launch_file_reparse_point"; return false; }
                if (!requireMachinePolicy) { reason = "ok"; return true; }

                var security = File.GetAccessControl(filePath,
                    AccessControlSections.Owner | AccessControlSections.Access);
                var owner = ((SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier))).Value;
                var rules = ReadRules(security);
                if (!IsTrustedMachineOwner(owner))
                { reason = "launch_file_owner_untrusted"; return false; }
                if (HasUnsafeUntrustedFileAccess(rules))
                { reason = "launch_file_acl_untrusted"; return false; }
                reason = "ok";
                return true;
            }
            catch { reason = "launch_file_unreadable"; return false; }
        }

        private static List<StagingAclRule> ReadRules(FileSystemSecurity security)
        {
            var result = new List<StagingAclRule>();
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true,
                targetType: typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule rule in rules)
            {
                result.Add(new StagingAclRule
                {
                    Sid = ((SecurityIdentifier)rule.IdentityReference).Value,
                    Rights = rule.FileSystemRights,
                    AccessType = rule.AccessControlType,
                    Inheritance = rule.InheritanceFlags,
                    Propagation = rule.PropagationFlags,
                    IsInherited = rule.IsInherited,
                });
            }
            return result;
        }

        private static bool IsAdoptableDirectoryPolicyWithReason(string owner,
            IEnumerable<StagingAclRule> rules, out string reason)
        {
            if (!IsTrustedMachineOwner(owner))
            {
                reason = "directory_owner_untrusted";
                return false;
            }
            if (HasDangerousUntrustedAccess(rules))
            {
                reason = "directory_acl_untrusted";
                return false;
            }
            reason = "ok";
            return true;
        }

        private static bool TryValidateUnmanagedBaseForManagedChild(string directory,
            out string reason)
        {
            if (!TryReadDirectoryPolicy(directory, out var owner, out var rules,
                    out var ignoredProtection, out reason)) return false;
            if (!IsAdoptableDirectoryPolicyWithReason(owner, rules, out reason)) return false;
            if (HasDangerousUntrustedAccessOnNewDirectoryChild(rules, LocalSystemSid))
            {
                reason = "directory_child_acl_untrusted";
                return false;
            }
            reason = "ok";
            return true;
        }

        private static bool HasRawRights(FileSystemRights rights, FileSystemRights typedMask,
            uint genericMask)
        {
            var raw = unchecked((uint)(int)rights);
            var mask = unchecked((uint)(int)typedMask) | genericMask;
            return (raw & mask) != 0;
        }

        private static List<string> BuildDirectoryChain(string directory)
        {
            var full = Path.GetFullPath(directory ?? "")
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var root = Path.GetPathRoot(full);
            if (!IsLocalDrivePath(full) || string.IsNullOrEmpty(root))
                return new List<string>();

            var result = new List<string> { root };
            var relative = full.Substring(root.Length)
                .Trim(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var current = root;
            if (relative.Length == 0) return result;
            foreach (var part in relative.Split(new[]
            {
                Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar,
            }, StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                result.Add(current);
            }
            return result;
        }

        private static bool IsLocalDrivePath(string path)
        {
            try
            {
                var root = Path.GetPathRoot(Path.GetFullPath(path ?? ""));
                return root != null && root.Length == 3 && char.IsLetter(root[0])
                    && root[1] == ':'
                    && (root[2] == Path.DirectorySeparatorChar
                        || root[2] == Path.AltDirectorySeparatorChar);
            }
            catch { return false; }
        }

        private static bool IsSafePart(string value, bool allowLeadingDot)
        {
            if (string.IsNullOrEmpty(value) || value.Length > 80) return false;
            for (var i = 0; i < value.Length; i++)
            {
                var c = value[i];
                if (char.IsLetterOrDigit(c) || c == '-' || c == '_') continue;
                if (allowLeadingDot && i == 0 && c == '.') continue;
                return false;
            }
            return true;
        }
    }
}
