<#
<<<<<<< HEAD
  Makes the source of the package that takes a computer back from the private Frontera pilot.

  Use the pinned non-console recovery source (Agent 1.33.7), with versions one above this checkout's pilot so Windows
  Installer accepts the upgrade. Only version fields change. The recovery source has no
  programs, service or manifest for the Windows screen, so the upgrade removes them.

  The commit made here is the same on every computer. It stays in the new folder and is never pushed.
=======
  Make a numbered, reproducible recovery checkout from the reviewed fleet commit.
  Keep the installer, enrollment, standalone RustDesk delivery and desktop support. Restore
  the pre-fleet tunnel reader and scheduler and omit the console service from the package.
  No shared branch is changed. Run from a clean, reviewed checkout before signing either MSI.
>>>>>>> claude/frontera-fleet-agent-78442df3
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
<<<<<<< HEAD
$accepted = '7437e772b40e556651220b9d52059dfbd369d81a' # Pinned non-console recovery source, Agent 1.33.7 with Companion 0.1.32
=======
$accepted = 'b84f7efe1ec4465b22e48426fc70ef05bacdfd30'
$release = (& git -C $PSScriptRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $release -cnotmatch '^[a-f0-9]{40}$' -or
    @(& git -C $PSScriptRoot status --porcelain).Count) { throw 'Use the clean, reviewed fleet revision.' }
>>>>>>> claude/frontera-fleet-agent-78442df3
$files = [ordered]@{
  'agent/EightWestAgent/EightWestAgent.csproj' = 'agent', '<Version>{0}</Version>'
  'agent/EightWestAgent/Worker.cs'             = 'agent', 'return "{0}";'
  'agent/EightWestAgent.Tests/Program.cs'      = 'agent', '"{0}", "the agent reports candidate version {0}"'
  'agent/installer/Product.wxs'                = 'agent', 'AgentVersion = "{0}.0"'
  'agent/WestyDesktop/WestyDesktop.csproj'     = 'companion', '<Version>{0}</Version>'
}
function Get-NextVersion([string]$Project) {
  if ([IO.File]::ReadAllText((Join-Path $PSScriptRoot $Project)) -notmatch '<Version>(\d+\.\d+)\.(\d+)</Version>') { throw "No version in $Project." }
  return $Matches[1] + '.' + ([int]$Matches[2] + 1)
}
$old = @{ agent = '1.35.2'; companion = '0.1.41' }
$new = @{ agent = Get-NextVersion 'EightWestAgent\EightWestAgent.csproj'; companion = Get-NextVersion 'WestyDesktop\WestyDesktop.csproj' }
foreach ($part in 'agent', 'companion') { if ([version]$new[$part] -le [version]$old[$part]) { throw 'The way back needs a higher version than the pinned recovery source.' } }

$out = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
$repository = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim().Replace('/', '\')
if (($out + '\').StartsWith($repository + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Make this source outside the repository.' }
if (Test-Path -LiteralPath $out) { throw 'The output folder already exists.' }
& git clone --quiet --shared --no-checkout (& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim() $out
<<<<<<< HEAD
if ($LASTEXITCODE -eq 0) { & git -C $out -c advice.detachedHead=false checkout --quiet --detach $accepted }
if ($LASTEXITCODE -ne 0) { throw 'The pinned non-console recovery source is not available.' }
=======
if ($LASTEXITCODE -eq 0) { & git -C $out -c advice.detachedHead=false checkout --quiet --detach $release }
if ($LASTEXITCODE -ne 0) { throw 'The source of the accepted pilot is not available.' }
>>>>>>> claude/frontera-fleet-agent-78442df3

# Use the old tunnel implementation even if the new scheduler or reader cannot initialize.
$restore = @('agent/FronteraTunnel', 'agent/FronteraTunnel.Tests', 'agent/EightWestAgent/WorkerFrontera.cs',
    'agent/EightWestAgent/WorkerFronteraRun.cs', 'agent/EightWestAgent/FronteraConsoleInstallation.cs',
    'agent/EightWestAgent/NoRedirectRealtimeWebSocket.cs', 'agent/EightWestAgent.Tests/FronteraHeartbeatTests.cs')
& git -C $out restore --source=$accepted --worktree -- @restore
if ($LASTEXITCODE) { throw 'Cannot recover the accepted desktop implementation.' }
# The old reader has no fleet installation type. Keep maintenance and update reporting independent.
function Remove-FleetBlock([string]$File, [string]$Start, [string]$End) {
    $path = Join-Path $out "agent/EightWestAgent/$File"
    $s = [IO.File]::ReadAllText($path)
    $i = $s.IndexOf($Start, [StringComparison]::Ordinal)
    $j = $s.IndexOf($End, [StringComparison]::Ordinal)
    if ($i -lt 0 -or $j -le $i) { throw "Unexpected recovery boundaries in $File." }
    [IO.File]::WriteAllText($path, $s.Remove($i, $j - $i), [Text.UTF8Encoding]::new($false))
}
Remove-FleetBlock 'Worker.cs' '            var installed = fronteraCandidate' '            var failed = _state.FailedInstallerSha256'
Remove-FleetBlock 'FleetInstaller.cs' '        internal static FronteraTunnelOffer.FleetInstallation' '    // End of fleet installation reader'
& git -C $out rm --quiet -- agent/EightWestAgent/FronteraFleetWake.cs
if ($LASTEXITCODE) { throw 'Could not exclude the fleet wake reader.' }
foreach ($file in $files.Keys) {
  $part, $form = $files[$file]
  $path = Join-Path $out $file
  $bytes = [IO.File]::ReadAllBytes($path)
  $mark = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
  $text = [IO.File]::ReadAllText($path)
  $from = $form -f $old[$part]
  if (($text.Length - $text.Replace($from, '').Length) -ne $from.Length) { throw "Unexpected version lines in $file." }
  [IO.File]::WriteAllText($path, $text.Replace($from, ($form -f $new[$part])), [Text.UTF8Encoding]::new($mark))
}
$identity = @{ GIT_AUTHOR_NAME = '8 West Ventures, LLC'; GIT_AUTHOR_EMAIL = 'recovery@localhost'; GIT_AUTHOR_DATE = '2026-12-19T00:00:00Z' }
$identity.GIT_COMMITTER_NAME = $identity.GIT_AUTHOR_NAME; $identity.GIT_COMMITTER_EMAIL = $identity.GIT_AUTHOR_EMAIL; $identity.GIT_COMMITTER_DATE = $identity.GIT_AUTHOR_DATE
$before = @{}
try {
  foreach ($name in $identity.Keys) { $before[$name] = [Environment]::GetEnvironmentVariable($name); [Environment]::SetEnvironmentVariable($name, $identity[$name]) }
<<<<<<< HEAD
  & git -C $out -c commit.gpgsign=false -c core.safecrlf=false commit --quiet --all --message "Package the pinned non-console recovery source as Agent $($new.agent) and Companion $($new.companion)"
=======
  & git -C $out -c commit.gpgsign=false -c core.safecrlf=false commit --quiet --all --message "Restore the desktop tunnel as Agent $($new.agent) and Companion $($new.companion)"
>>>>>>> claude/frontera-fleet-agent-78442df3
  if ($LASTEXITCODE -ne 0) { throw 'The recovery source could not be recorded.' }
} finally { foreach ($name in $before.Keys) { [Environment]::SetEnvironmentVariable($name, $before[$name]) } }
$changed = @(& git -C $out diff --name-only $release HEAD)
$allowed = @($files.Keys) + $restore + @('agent/EightWestAgent/FleetInstaller.cs','agent/EightWestAgent/FronteraFleetWake.cs')
foreach ($path in $changed) {
    if ($path -cnotin $allowed -and $path -cnotmatch '^agent/FronteraTunnel(\.Tests)?/') { throw "Unexpected change to $path." }
}
if (@(& git -C $out status --porcelain).Count -ne 0) { throw 'Recovery checkout is not clean.' }
[pscustomobject]@{ source = $out; commit = (& git -C $out rev-parse HEAD).Trim(); accepted = $accepted; agent = $new.agent; companion = $new.companion }
