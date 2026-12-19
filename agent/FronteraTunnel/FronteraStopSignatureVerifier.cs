using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using EightWest.FronteraLocal;

namespace EightWest.Agent
{
    internal sealed class FronteraStopSignatureVerifier : IFronteraStopSignatureVerifier
    {
        private const string SimpleName = "BouncyCastle.Cryptography";
        private const string FileName = SimpleName + ".dll";
        private const string AssemblyIdentity = SimpleName + ", Version=2.0.0.0, Culture=neutral, PublicKeyToken=072edcf4a5328938";
        // Official BouncyCastle.Cryptography 2.7.0 net461 release image.
        private const long FileSize = 4885392;
        private const string Sha256 = "4F96977E9C67334742C683410B3A361258219F0D3084A5E0BC10FBA96CF23A0D";
        private const string Ed25519Type = "Org.BouncyCastle.Math.EC.Rfc8032.Ed25519";

        private static readonly Lazy<FronteraStopSignatureVerifier> Installed = new Lazy<FronteraStopSignatureVerifier>(
            () => Load(() => Path.Combine(Path.GetDirectoryName(FronteraInstalledImages.Helper), FileName)));

        private delegate bool ValidatePublicKey(byte[] key, int offset);
        private delegate bool VerifySignature(byte[] signature, int signatureOffset, byte[] key, int keyOffset,
            byte[] body, int bodyOffset, int bodyLength);

        private readonly Assembly _assembly;
        private readonly ValidatePublicKey _validate;
        private readonly VerifySignature _verify;

        private FronteraStopSignatureVerifier(Assembly assembly, ValidatePublicKey validate, VerifySignature verify)
        {
            _assembly = assembly;
            _validate = validate;
            _verify = verify;
        }

        // Call at agent startup readiness. A package change requires an agent restart.
        internal static bool TryCreateInstalled(out IFronteraStopSignatureVerifier verifier)
        {
            var installed = Installed.Value;
            verifier = installed != null && !HasConflictingCopy(installed._assembly) ? installed : null;
            return verifier != null;
        }

#if FRONTERA_STOP_PROVIDER_TEST
        internal static IFronteraStopSignatureVerifier LoadForOfflineTest(string path) => Load(() => path);
#endif

        public bool VerifyEd25519(byte[] publicKey, byte[] body, byte[] signature)
        {
            if (publicKey?.Length != 32 || signature?.Length != 64 || body == null
                || body.Length > FronteraStopEvidence.MaxEnvelopeBytes) return false;
            try
            {
                return !HasConflictingCopy(_assembly) && VerifyCore(publicKey, body, signature)
                    && !HasConflictingCopy(_assembly);
            }
            catch (Exception error) when (error is ArgumentException || error is CryptographicException
                || error is InvalidOperationException || error is IOException || error is NotSupportedException)
            {
                return false;
            }
        }

        private bool VerifyCore(byte[] publicKey, byte[] body, byte[] signature)
            => _validate(publicKey, 0) && _verify(signature, 0, publicKey, 0, body, 0, body.Length);

        private static FronteraStopSignatureVerifier Load(Func<string> getPath)
        {
            var directories = new Stack<SafeFileHandle>();
            try
            {
                string path = getPath();
                if (Environment.OSVersion.Platform != PlatformID.Win32NT || !FileSystemPath(path)
                    || HasConflictingCopy(null)) return null;

                var parents = new Stack<string>();
                for (var dir = Directory.GetParent(path); dir != null; dir = dir.Parent) parents.Push(dir.FullName);
                var resolved = new StringBuilder(32768);
                while (parents.Count != 0) directories.Push(OpenCanonical(parents.Pop(), true, resolved, out _));

                using (var image = OpenCanonical(path, false, resolved, out var expectedFile))
                using (var stream = new FileStream(image, FileAccess.Read))
                using (var sha = SHA256.Create())
                {
                    if (stream.Length != FileSize || BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "") != Sha256
                        || AssemblyName.GetAssemblyName(path).FullName != AssemblyIdentity
                        || HasConflictingCopy(null)) return null;

                    // Load the verified file without a load-from search context or an assembly-name bind.
                    var assembly = Assembly.LoadFile(path);
                    if (assembly.FullName != AssemblyIdentity || assembly.GlobalAssemblyCache
                        || !string.Equals(assembly.Location, path, StringComparison.OrdinalIgnoreCase)
                        || HasConflictingCopy(assembly)) return null;

                    using (OpenCanonical(assembly.Location, false, resolved, out var actualFile))
                    {
                        if (!expectedFile.SameFile(actualFile)) return null;
                        var ed25519 = assembly.GetType(Ed25519Type, throwOnError: true);
                        if (ed25519.Assembly != assembly) return null;
                        var provider = new FronteraStopSignatureVerifier(assembly,
                            Bind<ValidatePublicKey>(ed25519, "ValidatePublicKeyFull", typeof(byte[]), typeof(int)),
                            Bind<VerifySignature>(ed25519, "Verify", typeof(byte[]), typeof(int), typeof(byte[]),
                                typeof(int), typeof(byte[]), typeof(int), typeof(int)));
                        return provider.SelfTest() && !HasConflictingCopy(assembly) ? provider : null;
                    }
                }
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException
                || error is SecurityException || error is ArgumentException || error is BadImageFormatException
                || error is TypeLoadException || error is MemberAccessException || error is InvalidOperationException
                || error is CryptographicException || error is NotSupportedException)
            {
                return null;
            }
            finally
            {
                while (directories.Count != 0) directories.Pop().Dispose();
            }
        }

        private static bool FileSystemPath(string path)
        {
            if (string.IsNullOrEmpty(path) || !string.Equals(path, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase)
                || !string.Equals(Path.GetFileName(path), FileName, StringComparison.OrdinalIgnoreCase)) return false;
            string root = Path.GetPathRoot(path);
            return root.Length == 3 && root[1] == ':' && root[2] == '\\' && new DriveInfo(root).DriveType == DriveType.Fixed;
        }

        private static bool HasConflictingCopy(Assembly trusted)
        {
            // An already loaded assembly may represent older bytes at today's path.
            foreach (var loaded in AppDomain.CurrentDomain.GetAssemblies())
                if (!ReferenceEquals(loaded, trusted)
                    && string.Equals(loaded.GetName().Name, SimpleName, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static T Bind<T>(Type type, string name, params Type[] parameters) where T : Delegate
        {
            var method = type.GetMethod(name, BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly,
                binder: null, types: parameters, modifiers: null);
            if (method == null || method.ReturnType != typeof(bool)) throw new MissingMethodException(type.FullName, name);
            return (T)Delegate.CreateDelegate(typeof(T), method);
        }

        private bool SelfTest()
        {
            // RFC 8032 section 7.1 test 2 signs the single byte 0x72. Its public key and signature are published there.
            var key = DecodeHex(
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
            var signature = DecodeHex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
            var identity = new byte[32];
            identity[0] = 1;
            return VerifyCore(key, new byte[] { 0x72 }, signature)
                && !VerifyCore(key, new byte[] { 0x73 }, signature) && !_validate(identity, 0);
        }

        private static byte[] DecodeHex(string value)
        {
            var bytes = new byte[value.Length / 2];
            for (int i = 0; i < bytes.Length; i++) bytes[i] = Convert.ToByte(value.Substring(i * 2, 2), 16);
            return bytes;
        }

        private static SafeFileHandle OpenCanonical(string path, bool directory, StringBuilder resolved, out FileInformation file)
        {
            const uint listDirectory = 1, genericRead = 0x80000000, shareRead = 1, shareWrite = 2, openExisting = 3;
            const uint openReparsePoint = 0x00200000, directorySemantics = 0x02000000;
            var handle = CreateFile(path, directory ? listDirectory : genericRead, directory ? shareRead | shareWrite : shareRead,
                IntPtr.Zero, openExisting, openReparsePoint | (directory ? directorySemantics : 0), IntPtr.Zero);
            try
            {
                var expectedAttributes = directory ? FileAttributes.Directory : 0;
                const FileAttributes checkedAttributes = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
                if (handle.IsInvalid || !GetFileInformationByHandle(handle, out file)
                    || (file.Attributes & checkedAttributes) != expectedAttributes || (!directory && file.Links != 1))
                    throw new IOException("Frontera signature provider path is unavailable.");

                resolved.Clear();
                var length = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
                if (length == 0 || length >= resolved.Capacity
                    || !string.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Frontera signature provider path resolved to a different location.");

                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            internal FileAttributes Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            internal bool SameFile(FileInformation other)
                => Volume == other.Volume && IndexHigh == other.IndexHigh && IndexLow == other.IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation file);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint capacity, uint flags);
    }
}
