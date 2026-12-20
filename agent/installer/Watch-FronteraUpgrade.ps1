<#
  Run from an independent, elevated deployment job before offering the fleet MSI.
  The job supplies a local copy of the reviewed signed forward recovery MSI and the
  approved digest from a separate release record. Keep this process outside the Agent.
  There is no task registration or download. A stopped watcher does not imply success.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RecoveryMsi,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ApprovedSha256,
    [ValidateRange(1,1440)][int]$WatchMinutes = 120,
    [switch]$StageOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Use elevated 64-bit Windows PowerShell.' }
$programs = [Environment]::GetFolderPath('ProgramFiles')
$homeDir = Join-Path $programs '8 West IT'
$folder = Join-Path $homeDir 'Milepost Recovery'
$local = Join-Path $folder 'agent-template-core-v1.35.3.msi'
$image = Join-Path $homeDir 'Agent\EightWestAgent.exe'
foreach ($dir in $homeDir,$folder) {
    if (!(Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir }
    if (((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Unexpected recovery directory.' }
    $acl = Get-Acl -LiteralPath $dir
    $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { throw 'Unexpected recovery owner.' }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
            ($rule.FileSystemRights -band 0x500D0156)) { throw 'Recovery directory is writable by other users.' }
    }
}
function Assert-RecoveryMedia([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -ge 30000000 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash -ine $ApprovedSha256) { throw 'Recovery size or digest mismatch.' }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or
        $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne '8 West Ventures, LLC') {
        throw 'Recovery signature mismatch.'
    }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase($Path,0)
    try {
        foreach ($p in @('ProductVersion','1.35.3.0'), @('UpgradeCode','{7B3F2A14-9C6E-4D2B-AE51-8F0C2D6A1E90}'), @('MP_PACKAGE_LAYOUT','core-v2')) {
            $view = $db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$($p[0])'")
            try {
                $view.Execute()
                if ($view.Fetch().StringData(1) -cne $p[1]) { throw 'Wrong recovery product.' }
            } finally { $view.Close() }
        }
    } finally {
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
}
if (!(Test-Path -LiteralPath $local)) {
    Assert-RecoveryMedia $RecoveryMsi
    [IO.File]::Copy((Resolve-Path -LiteralPath $RecoveryMsi).Path,$local,$false)
}
$pin = [IO.File]::Open($local,'Open','Read','Read')
try {
    Assert-RecoveryMedia $local
    Write-Output 'Verified local forward recovery 1.35.3.'
    if ($StageOnly) { return }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $down = $null
    while ($clock.Elapsed.TotalMinutes -lt $WatchMinutes) {
        Start-Sleep -Seconds 10
        # Ignore an in-progress transaction, rollback, uninstall, a newer build and a disabled service.
        $version = Get-ItemPropertyValue 'HKLM:\SOFTWARE\8WestIT\Agent' InstallCommitVersion -ErrorAction SilentlyContinue
        if ($version -ne '1.35.2' -or !(Test-Path -LiteralPath $image) -or
            (Get-Item -LiteralPath $image).VersionInfo.FileVersion -ne '1.35.2.0') { $down = $null; continue }
        $service = Get-Service -Name EightWestAgent -ErrorAction Stop
        if ($service.StartType -ne 'Automatic' -or $service.Status -ne 'Stopped') { $down = $null; continue }
        if ($null -eq $down) { $down = $clock.Elapsed; continue }
        if (($clock.Elapsed - $down).TotalSeconds -lt 150) { continue }
        # The recovery MSI independently repeats its session check under SYSTEM.
        if (Get-Process -Name 'Frontera','Frontera.Console','Frontera.Peer' -ErrorAction SilentlyContinue) { continue }
        $remote = @(Get-CimInstance Win32_Process -Filter "Name='rustdesk.exe'" -OperationTimeoutSec 5)
        if ($remote | Where-Object { !$_.CommandLine -or $_.CommandLine -match '--cm\b' }) { continue }
        Assert-RecoveryMedia $local
        $service.Refresh()
        if ($service.Status -ne 'Stopped' -or (Get-Item -LiteralPath $image).VersionInfo.FileVersion -ne '1.35.2.0') { continue }
        $run = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "/i `"$local`" /qn /norestart" -WindowStyle Hidden -PassThru
        if (!$run.WaitForExit(300000)) { throw 'Recovery result unknown. Inspect the MSI transaction before retry.' }
        if ($run.ExitCode -eq 3010) { throw 'Recovery requires a manual restart. Verify access before restarting.' }
        if ($run.ExitCode -ne 0 -or (Get-Service EightWestAgent).Status -ne 'Running' -or
            (Get-Item -LiteralPath $image).VersionInfo.FileVersion -ne '1.35.3.0') { throw "Recovery needs attention. Installer exit $($run.ExitCode)." }
        Write-Output 'Recovery service running. Confirm a fresh heartbeat and remote access.'
        return
    }
    if ($null -ne $down) { throw 'Recovery still pending. Check active sessions and service health.' }
    Write-Output 'Watch ended. Verify the installed version and heartbeat independently.'
} finally { $pin.Dispose() }
