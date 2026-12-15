using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Threading;
using EightWest.Agent;

namespace Frontera.StopProof.Tests
{
    // Only the synthetic checks use a child process. Production receives a vetted in-process provider.
    internal sealed class GoSignatureVerifier : IFronteraStopSignatureVerifier
    {
        private readonly string _exe;
        internal Action AfterVerification;

        internal GoSignatureVerifier(string executable) { _exe = Path.GetFullPath(executable); }

        public bool VerifyEd25519(byte[] publicKey, byte[] body, byte[] signature)
        {
            using (var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = _exe,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                },
            })
            {
                process.StartInfo.EnvironmentVariables.Clear();
                if (!process.Start()) return false;
                using (var watchdog = new CancellationTokenSource(5000))
                using (watchdog.Token.Register(() => Kill(process)))
                {
                    try
                    {
                        using (var pipe = process.StandardInput.BaseStream)
                        using (var writer = new BinaryWriter(pipe))
                        {
                            writer.Write((byte)'V');
                            foreach (var bytes in new[] { publicKey, body, signature })
                            { writer.Write(bytes.Length); writer.Write(bytes); }
                        }
                        var first = process.StandardOutput.BaseStream.ReadByte();
                        var last = process.StandardOutput.BaseStream.ReadByte();
                        process.WaitForExit();
                        if (watchdog.IsCancellationRequested || process.ExitCode != 0 || first != 'V' || last != -1) return false;
                        AfterVerification?.Invoke();
                        return true;
                    }
                    finally { Kill(process); }
                }
            }
        }

        private static void Kill(Process process)
        {
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            catch (Win32Exception) { }
        }
    }
}
