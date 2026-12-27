using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

internal static class PlainShellTests
{
    internal static async Task Run(Func<string, string> arguments, Func<StreamWriter, string, Task> send, bool companion)
    {
        async Task Verify(string script, int expected, string header = null, string output = null)
        {
            var name = (companion ? "8West-Westy-Shell-" : "8West-Westy-Terminal-") + Guid.NewGuid().ToString("N");
            var args = arguments(name);
            const string prefix = "-NoLogo -NoProfile -NonInteractive -Command \"";
            if (!args.StartsWith(prefix) || !args.EndsWith("\"") || args.EndsWith("\\\"")
                || args.IndexOf('"', prefix.Length) != args.Length - 1 || !args.Contains(name)
                || args.Contains("EncodedCommand") || args.Contains("Base64") || args.Contains("private-marker"))
                throw new Exception("Unexpected starter arguments");
            var exe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            using (var pipe = new NamedPipeServerStream(name, PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
            using (var child = Process.Start(new ProcessStartInfo(exe, args) {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            }))
            {
                var stdout = child.StandardOutput.ReadToEndAsync();
                var stderr = child.StandardError.ReadToEndAsync();
                using (var timeout = new System.Threading.CancellationTokenSource(15000))
                    await pipe.WaitForConnectionAsync(timeout.Token);
                using (var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, true))
                {
                    if (header == null) await send(writer, script);
                    else
                    {
                        if (companion) writer.WriteLine("go");
                        writer.WriteLine(header);
                        writer.Write(script);
                    }
                }
                if (header != null) pipe.Dispose();
                if (output == "stdin-ok")
                {
                    // A UTF-8 console can put a BOM on the first line.
                    child.StandardInput.WriteLine();
                    child.StandardInput.WriteLine(output);
                }
                if (!child.WaitForExit(15000)) { child.Kill(); throw new Exception("Starter waited for EOF"); }
                var error = (await stderr).Trim();
                if (child.ExitCode != expected || (output != null && (await stdout).Trim() != output)
                    || (expected == 125 && (error != "The script could not be read in full." || (await stdout) != "")))
                    throw new Exception("Expected " + expected + ", got " + child.ExitCode + ": " + error);
            }
        }

        const string probe = "$s=$MyInvocation.MyCommand.ScriptBlock.ToString()\r\n"
            + "[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s)))\n"
            + "$x=@'\r\n'private-marker' \"\u00e9 \u20ac \u2713 \ud83d\ude00\"\n'@\r\n#";
        var script = probe + new string('x', companion ? 6000 - Encoding.UTF8.GetByteCount(probe) - 1 : 16000 - probe.Length - 1) + "\n";
        using (var sha = SHA256.Create())
            await Verify(script, 0, output: BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(script))));
        await Verify("  #\n", 0);
        await Verify("exit 7", 7);
        await Verify("cmd.exe /c exit 5", 0);
        await Verify("end { cmd.exe /c exit 5 }", 0);
        await Verify("'sample' | findstr.exe missing", 0);
        await Verify("Get-Variable privateMissingVariable -ErrorAction SilentlyContinue", 0);
        await Verify("Write-Error 'test' -ErrorAction Continue", 0);
        await Verify("Get-Variable privateMissingVariable", 1);
        if (!companion) await Verify("[void][Console]::ReadLine(); [Console]::ReadLine()", 0, output: "stdin-ok");
        await Verify("throw 'test'", 1);
        await Verify("if (", 1);
        await Verify("'private-marker'; exit 9", 125, "100");
        await Verify("'private-marker'; exit 9", 125, "invalid");
        Console.WriteLine("Plain PowerShell starter checks passed");
    }
}
