<#
<<<<<<< HEAD
  Installs the pinned non-console recovery source (1.33.7), upgrades it to the Frontera pilot, goes back with the recovery package and uninstalls, on a
  throwaway GitHub runner. All packages are unsigned. The two programs for the Windows screen are stand-ins: what counts here is
  what Windows Installer does with them, with the service and with the enrollment.
=======
  Rehearse a pre-fleet MSI, the standalone helper, takeover, busy deferral and forward recovery.
  Use the accepted test media and matching reviewed Frontera desktop files on a disposable runner.
>>>>>>> claude/frontera-fleet-agent-78442df3
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PreviousMsi,
    [Parameter(Mandatory)][string]$LegacyHelperMsi,
    [Parameter(Mandatory)][string]$DesktopDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:ImageOS -ne 'win22' -or !$env:RUNNER_TEMP -or (Get-Service EightWestAgent -ErrorAction SilentlyContinue)) {
    throw 'This rehearsal installs and removes services. It only runs on a disposable GitHub runner.'
}
$agent = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$root = Join-Path $env:RUNNER_TEMP 'frontera-pilot'
$null = New-Item -ItemType Directory -Path $root, "$root\console"
$home64 = Join-Path $env:ProgramFiles '8 West IT\Agent'
$frontera = Join-Path $home64 'Frontera'
$key = -join (1..64 | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
$script:passed = 0
function Check([bool]$Good, [string]$Name) { if (!$Good) { throw "Rehearsal: $Name" }; Write-Host "ok  $Name"; $script:passed++ }

# Stand-ins. The first one is a real service, so its account, its identity and its access to its own file are used for real.
$service = @'
[assembly: System.Reflection.AssemblyInformationalVersion("0.1.25")]
public sealed class StandIn : System.ServiceProcess.ServiceBase {
    public static void Main() { Run(new StandIn()); }
}
'@
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
[IO.File]::WriteAllText("$root\service.cs", $service)
& $compiler /nologo /platform:x64 /r:System.ServiceProcess.dll "/out:$root\console\Frontera.Peer.exe" "$root\service.cs"
if ($LASTEXITCODE -ne 0) { throw 'The stand-in did not build.' }
Copy-Item "$root\console\Frontera.Peer.exe" "$root\console\Frontera.Console.exe"
[IO.File]::WriteAllText("$root\console\libsodium-LICENSE.txt", "ISC License`nFrank Denis (stand-in)")

$build = @{ DesktopDirectory = $DesktopDirectory; FronteraWakeTarget = 'wss://wake.example.test' }
$back = & "$agent\New-FronteraRecoverySource.ps1" -OutputDirectory "$root\recovery-source"
$again = & "$agent\New-FronteraRecoverySource.ps1" -OutputDirectory "$root\recovery-source-2"
Check ($back.commit -ceq $again.commit) 'the recovery source is the same every time'
<<<<<<< HEAD
& git clone --quiet --shared --no-checkout "$root\recovery-source" "$root\accepted-source"
& git -C "$root\accepted-source" -c advice.detachedHead=false checkout --quiet --detach $back.accepted
if ($LASTEXITCODE -ne 0) { throw 'The pinned non-console recovery source is not available.' }
$accepted = & "$agent\Build-FronteraPilot.ps1" -OutputDirectory "$root\accepted" -RustDeskInstaller $rustDesk -SourceRoot "$root\accepted-source"
$pilot = & "$agent\Build-FronteraPilot.ps1" -OutputDirectory "$root\pilot" -RustDeskInstaller $rustDesk -ConsoleDirectory "$root\console"
$recovery = & "$agent\Build-FronteraPilot.ps1" -OutputDirectory "$root\recovery" -RustDeskInstaller $rustDesk -SourceRoot $back.source
=======
$pilot = & "$agent\Build-FronteraPilot.ps1" @build -OutputDirectory "$root\pilot" -ConsoleDirectory "$root\console"
$recovery = & "$agent\Build-FronteraPilot.ps1" @build -OutputDirectory "$root\recovery" -SourceRoot $back.source
>>>>>>> claude/frontera-fleet-agent-78442df3
& "$PSScriptRoot\Test-FronteraPilotPackage.ps1" -PilotDirectory "$root\pilot" -RecoveryDirectory "$root\recovery"

function Invoke-Installer([string]$Name, [string]$Arguments) {
    $log = "$root\$Name.log"
    $process = Start-Process msiexec.exe -ArgumentList "$Arguments /qn /norestart /l*v `"$log`"" -PassThru
    $null = $process.Handle # Keeps the exit code readable.
    if (!$process.WaitForExit(180000)) {
        # An installer that waits forever would leave somebody's computer halfway, so this is a failure and not a slow runner.
        Get-Content -LiteralPath $log -Tail 25 | Out-Host
        Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'msiexec|EightWest|Frontera|Westy' } | Format-List Name, ProcessId, ParentProcessId, CommandLine, CreationDate | Out-Host
        Get-CimInstance Win32_Service -Filter "Name LIKE 'EightWest%'" | Format-List Name, State, ProcessId, CheckPoint, WaitHint | Out-Host
        Get-Content -LiteralPath "$env:ProgramData\8WestIT\Agent\agent.log" -Tail 30 -ErrorAction SilentlyContinue | Out-Host
        throw "Rehearsal: $Name did not finish in three minutes."
    }
    Write-Host "$Name ended with $($process.ExitCode)"
    if ($process.ExitCode -ne 0) { Select-String -LiteralPath $log -Pattern 'Return value 3|Error \d{4}|Disallowing' -Context 4, 0 | Select-Object -First 6 | Out-Host }
    return $process.ExitCode
}
function Assert-Installed([string]$Version, [bool]$Console) {
    $entries = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -ceq 'Milepost Agent' })
    Check ($entries.Count -eq 1 -and $entries[0].DisplayVersion -ceq $Version) "Windows lists one Milepost Agent, $Version"
    foreach ($file in @('EightWestAgent.exe', 'Westy\WestyDesktop.exe', 'SharpSnmpLib.dll', 'Westy\WebView2Loader.dll', 'Runtime\LICENSE')) {
        Check (Test-Path -LiteralPath (Join-Path $home64 $file) -PathType Leaf) "$Version has $file"
    }
    Check ((Get-Item "$home64\EightWestAgent.exe").VersionInfo.FileVersion -ceq $Version) "the Agent itself is $Version"
    Check ((Get-Service EightWestAgent).StartType -eq 'Automatic') "$Version keeps the Agent's service"
    Check ((Get-ItemProperty 'HKLM:\SOFTWARE\8WestIT\Agent').EnrollKey -ceq $key) "$Version keeps the enrollment"
    Check (!(Test-Path -LiteralPath "$home64\rustdesk-setup.exe")) "$Version leaves the vendor installer out"
    foreach ($file in 'Frontera.exe','BouncyCastle.Cryptography.dll','ui/index.html','ui/main.js','ui/style.css') {
        Check ((Get-FileHash (Join-Path $frontera $file)).Hash -ceq (Get-FileHash (Join-Path $DesktopDirectory $file)).Hash) "$Version owns $file"
    }
    Check (@($installer.RelatedProducts($legacyCode)).Count -eq 0) "$Version removed the separate product"
    $parts = 'Frontera.Peer.exe', 'Frontera.Console.exe', 'frontera-console.json', 'frontera-console.cat', 'libsodium-LICENSE.txt'
    $present = @($parts | Where-Object { Test-Path -LiteralPath (Join-Path $frontera $_) })
    $registered = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EightWestFronteraPeer'
    if ($Console) { Check ($present.Count -eq 5 -and $registered) "$Version has the five files and the media service" }
    else { Check ($present.Count -eq 0 -and !$registered) "$Version has none of the five files and no media service" }
}

<<<<<<< HEAD
Check ((Invoke-Installer 'accepted' "/i `"$($accepted.msi)`" ENROLLKEY=$key PORTAL=https://127.0.0.1:9") -eq 0) 'the pinned non-console package installs'
$null = New-Item -ItemType Directory -Force -Path $frontera
[IO.File]::WriteAllText("$frontera\Frontera.exe", 'helper') # Belongs to the helper's own package.
Assert-Installed $accepted.version $false
=======
Check ((Invoke-Installer 'accepted' "/i `"$PreviousMsi`" ENROLLKEY=$key PORTAL=https://127.0.0.1:9") -eq 0) 'the accepted Agent installs'
Check ((Invoke-Installer 'legacy' "/i `"$LegacyHelperMsi`"") -eq 0) 'the independent helper installs'
$installer = New-Object -ComObject WindowsInstaller.Installer
$legacyCode = '{F53D597C-7D26-49FF-ABFE-8F630B069BDB}'
Check (@($installer.RelatedProducts($legacyCode)).Count -eq 1) 'the separate product owns the existing helper'
>>>>>>> claude/frontera-fleet-agent-78442df3

Check ((Invoke-Installer 'pilot' "/i `"$($pilot.msi)`"") -eq 0) 'the pilot installs over it'
Assert-Installed $pilot.version $true
# The same five settings that the Agent asks for before it offers a connection, see FronteraConsoleInstallation.IsServiceReady.
$settings = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\EightWestFronteraPeer'
$image = "$frontera\Frontera.Peer.exe"
Check ($settings.GetValue('Type') -eq 0x10 -and $settings.GetValue('Start') -eq 3) 'the media service is its own process and starts on demand'
Check ($settings.GetValue('ServiceSidType') -eq 1) "the media service has an identity of its own ($($settings.GetValue('ServiceSidType')))"
Check (($settings.GetValue('RequiredPrivileges') -join ';') -ceq 'SeChangeNotifyPrivilege') 'and only the privilege that every process has'
Check ($settings.GetValue('ObjectName') -eq 'NT AUTHORITY\LocalService') 'the media service runs as LocalService'
Check ($settings.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames') -eq "`"$image`"") 'its image is quoted and has no arguments'
Check ($null -eq $settings.GetValue('FailureActions') -and $null -eq $settings.GetValue('DependOnService')) 'it has no recovery actions and no dependency'
Check ((Get-Service EightWestFronteraPeer).Status -eq 'Stopped') 'the installer did not start it'
$digest = { param($file) (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() }
Check ((& $digest "$frontera\frontera-console.json") -ceq $pilot.unsigned_candidate_sha256) 'the installed manifest is the one that was built'
$named = (Get-Content -Raw "$frontera\frontera-console.json" | ConvertFrom-Json).components
Check ((& $digest "$home64\EightWestAgent.exe") -ceq $named.agent.sha256 -and (& $digest $image) -ceq $named.peer.sha256 -and
    (& $digest "$frontera\Frontera.Console.exe") -ceq $named.helper.sha256) 'it names the installed programs'
# Only the folder owner may differ.
$rights = { param($path) (Get-Acl -LiteralPath $path).GetSecurityDescriptorSddlForm('Access') }
Check ((& $rights $frontera) -ceq (& $rights "$home64\Westy")) "the folder has the rights of the Agent's other folders: $(& $rights $frontera) / $(& $rights "$home64\Westy")"
Check ((Get-Acl -LiteralPath $image).Sddl -ceq (Get-Acl -LiteralPath "$home64\EightWestAgent.exe").Sddl) "the programs have the rights and the owner of the Agent: $((Get-Acl -LiteralPath $image).Sddl)"
Start-Service EightWestFronteraPeer
Check ((Get-Service EightWestFronteraPeer).Status -eq 'Running') 'it can start from this folder'

Check ((Invoke-Installer 'busy-recovery' "/i `"$($recovery.msi)`"") -ne 0) 'an active media service defers replacement'
Check ((Get-Service EightWestFronteraPeer).Status -eq 'Running') 'maintenance left the live session alone'
Assert-Installed $pilot.version $true
Stop-Service EightWestFronteraPeer
Check ((Invoke-Installer 'recovery' "/i `"$($recovery.msi)`"") -eq 0) 'the recovery package installs over the pilot'
Assert-Installed $recovery.version $false
Check (@(Get-Process 'Frontera.Peer' -ErrorAction SilentlyContinue).Count -eq 0) 'the media service has ended'
Check ((Invoke-Installer 'pilot-again' "/i `"$($pilot.msi)`"") -ne 0) 'the pilot is refused as an older version'
Assert-Installed $recovery.version $false

Check ((Invoke-Installer 'uninstall' "/x `"$($recovery.msi)`"") -eq 0) 'the recovery package uninstalls'
Check (!(Get-Service EightWestAgent -ErrorAction SilentlyContinue) -and !(Test-Path "$home64\EightWestAgent.exe")) 'nothing of the Agent stays behind'
Check (!(Test-Path -LiteralPath "$frontera\Frontera.exe")) 'uninstall removed the desktop helper'
Check (@($installer.RelatedProducts($legacyCode)).Count -eq 0) 'no second file owner remains'
Write-Host "PASS $script:passed rehearsal checks."
