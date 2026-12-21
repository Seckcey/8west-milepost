# Fresh only. Qualify the same independent module that the fixture serves after enrollment.
function Initialize-FreshRustDeskTrust([string]$Msi) {
    . "$repo/agent/Test-MilepostMsi.ps1" -MsiPath $Msi -FronteraConsole
    $directory = [IO.Directory]::CreateDirectory((Join-Path $root 'rustdesk-trust')).FullName
    $file = Join-Path $directory 'rustdesk-setup.exe'
    $manifest = Get-Content -Raw "$repo/agent/signing/signing-manifest.json" | ConvertFrom-Json
    $pin = $manifest.artifacts | Where-Object logicalName -eq 'rustdesk-bundled-installer'
    . "$repo/agent/Invoke-MilepostHttpsDownload.ps1"
    $null = Invoke-MilepostHttpsDownload -Url $pin.downloadUrl -OutFile $file
    if ((Get-Item -LiteralPath $file).Length -ne $pin.pinnedBytes) { throw 'Unexpected vendor installer length.' }
    $null = & "$repo/agent/Test-RustDeskInstaller.ps1" -Path $file -ExpectedSha256 $pin.pinnedSha256
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if (!$signature.TimeStamperCertificate) { throw 'The vendor signature has no timestamp certificate.' }
    $ca = [Security.Cryptography.X509Certificates.X509Store]::new('CA','LocalMachine')
    try {
        $ca.Open('ReadWrite')
        $known = @($ca.Certificates | ForEach-Object Thumbprint)
        foreach ($leaf in $signature.SignerCertificate,$signature.TimeStamperCertificate) {
            $issuers = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
            $issuers.Import($file)
            # Windows may already have fetched an AIA issuer into the build user's cache.
            # ExtraStore supplies candidates, never trust anchors. Only a machine-trusted path is installed.
            foreach ($machine in $false,$true) {
                $chain = [Security.Cryptography.X509Certificates.X509Chain]::new($machine)
                try {
                    $chain.ChainPolicy.ExtraStore.AddRange($issuers)
                    $chain.ChainPolicy.RevocationMode = 'NoCheck'
                    # Discover issuers even after a timestamped leaf expires. WinVerifyTrust judges signing time.
                    $chain.ChainPolicy.VerificationFlags = 'IgnoreNotTimeValid'
                    $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(20)
                    $valid = $chain.Build($leaf)
                    if ($machine -and !$valid) {
                        throw "Machine issuer chain for [$($leaf.Subject)] failed: $($chain.ChainStatus.Status -join ', ')."
                    }
                    for ($i = 1; $i -lt $chain.ChainElements.Count; $i++) {
                        $issuer = $chain.ChainElements[$i].Certificate
                        if (!$machine) { [void]$issuers.Add($issuer); continue }
                        if ($i -eq $chain.ChainElements.Count - 1 -or $issuer.Thumbprint -in $known) { continue }
                        # Record before Add so deadline recovery can also undo a partial setup.
                        [IO.File]::AppendAllText((Join-Path $root 'fresh-ca.txt'),$issuer.Thumbprint + [Environment]::NewLine)
                        if (!$ca.Certificates.Find('FindByThumbprint',$issuer.Thumbprint,$false).Count) { $ca.Add($issuer) }
                        $known += $issuer.Thumbprint
                        Write-Host "Fresh fixture added LocalMachine\CA [$($issuer.Subject)] $($issuer.Thumbprint)."
                    }
                } finally { $chain.Dispose() }
            }
        }
    } finally { $ca.Close() }

    # SYSTEM's own cache is separate. Run a fixed read-only check in that account, using
    # GENERIC_VERIFY_V2 on the PE with all URL retrieval restricted to the cache.
    $verify = {
        param($Path)
        $ErrorActionPreference = 'Stop'
        if (![Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { throw 'Expected SYSTEM.' }
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FreshFileTrust {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private class FileInfo { public uint Size; public string Path; public IntPtr File, Subject; }
    [StructLayout(LayoutKind.Sequential)]
    private class TrustData {
        public uint Size; public IntPtr Policy, Sip; public uint Ui=2, Revocation=0, Choice=1;
        public IntPtr File; public uint StateAction=0; public IntPtr State, Url;
        public uint ProviderFlags=0x1000, UiContext=0; // WTD_CACHE_ONLY_URL_RETRIEVAL
    }
    [DllImport("wintrust.dll", ExactSpelling=true)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, [In] TrustData data);
    public static int Verify(string path) {
        var f = new FileInfo { Size=(uint)Marshal.SizeOf(typeof(FileInfo)), Path=path };
        var data = new TrustData { Size=(uint)Marshal.SizeOf(typeof(TrustData)), File=Marshal.AllocHGlobal((int)f.Size) };
        Marshal.StructureToPtr(f, data.File, false);
        try {
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(IntPtr.Zero, ref action, data);
        } finally { Marshal.DestroyStructure(data.File, typeof(FileInfo)); Marshal.FreeHGlobal(data.File); }
    }
}
'@
        [Environment]::Exit([FreshFileTrust]::Verify($Path))
    }
    # The task executes only inbox PowerShell with the fixed verifier embedded in its action.
    $command = "& { $verify } '" + $file.Replace("'","''") + "'; exit 1"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot/System32/WindowsPowerShell/v1.0/powershell.exe" -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
    $task = 'Milepost-FreshTrust-' + $ScenarioRun.ToString('N')
    Register-ScheduledTask -TaskName $task -Action $action -User SYSTEM -ErrorAction Stop | Out-Null
    Start-ScheduledTask -TaskName $task
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $taskState = (Get-ScheduledTask -TaskName $task).State
        $info = Get-ScheduledTaskInfo -TaskName $task
        if ($taskState -eq 'Ready' -and $info.LastRunTime.Year -gt 2000 -and $info.LastTaskResult -notin 0x41301,0x41303) {
            if ($info.LastTaskResult -ne 0) { throw ('Offline SYSTEM WinVerifyTrust status=0x{0:X8}.' -f $info.LastTaskResult) }
            Write-Host 'Fresh fixture precondition passed: offline SYSTEM WinVerifyTrust status=0x00000000 for the pinned module.'
            return
        }
        Start-Sleep -Milliseconds 200
    } while ($timer.Elapsed.TotalSeconds -lt 60)
    throw "Offline SYSTEM verification did not finish in 60 seconds; last task status=$($info.LastTaskResult)."
}

function Remove-FreshRustDeskTrust {
    $task = 'Milepost-FreshTrust-' + $ScenarioRun.ToString('N')
    try {
        $owned = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        if ($owned) {
            if ($owned.State -eq 'Running') { Stop-ScheduledTask -TaskName $task }
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        }
    } finally {
        $receipt = Join-Path $root 'fresh-ca.txt'
        if ([IO.File]::Exists($receipt)) {
            foreach ($thumb in [IO.File]::ReadAllLines($receipt)) {
                if ($thumb -notmatch '\A[0-9a-f]{40}\z') { throw 'Invalid Fresh intermediate certificate receipt.' }
                $entry = "Cert:\LocalMachine\CA\$thumb"
                if (Test-Path -LiteralPath $entry) { Remove-Item -LiteralPath $entry }
            }
        }
    }
}
