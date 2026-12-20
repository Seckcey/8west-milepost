<#
  Makes the source of the package that takes a computer back from the private Frontera pilot.

  Windows Installer refuses an older version, so the way back is the source of the last accepted pilot, 1.33.7, with a version
  one above the pilot of this checkout. Nothing but the version differs from what was installed and accepted before. It has no
  programs, service or manifest for the Windows screen, so the upgrade removes them.

  The commit made here is the same on every computer. It stays in the new folder and is never pushed.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$accepted = '7437e772b40e556651220b9d52059dfbd369d81a' # Agent 1.33.7 with Companion 0.1.32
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
$old = @{ agent = '1.33.7'; companion = '0.1.32' }
$new = @{ agent = Get-NextVersion 'EightWestAgent\EightWestAgent.csproj'; companion = Get-NextVersion 'WestyDesktop\WestyDesktop.csproj' }
. "$PSScriptRoot\installer\CorePackage.ps1"
Assert-MpFronteraVersion $new.agent $new.companion '' $false
foreach ($part in 'agent', 'companion') { if ([version]$new[$part] -le [version]$old[$part]) { throw 'The way back needs a higher version than the last accepted one.' } }

$out = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
$repository = (& git -C $PSScriptRoot rev-parse --show-toplevel).Trim().Replace('/', '\')
if (($out + '\').StartsWith($repository + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Make this source outside the repository.' }
if (Test-Path -LiteralPath $out) { throw 'The output folder already exists.' }
& git clone --quiet --shared --no-checkout (& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim() $out
if ($LASTEXITCODE -eq 0) { & git -C $out -c advice.detachedHead=false checkout --quiet --detach $accepted }
if ($LASTEXITCODE -ne 0) { throw 'The source of the accepted pilot is not available.' }

if ((& git -C $out rev-parse HEAD) -cne $accepted -or
    (Test-Path -LiteralPath (Join-Path $out 'agent/EightWestAgent/FronteraConsoleInstallation.cs'))) {
    throw 'Recovery must restore the pinned pre-console source without v3 admission.'
}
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
  & git -C $out -c commit.gpgsign=false -c core.safecrlf=false commit --quiet --all --message "Go back to the accepted pilot as Agent $($new.agent) and Companion $($new.companion)"
  if ($LASTEXITCODE -ne 0) { throw 'The recovery source could not be recorded.' }
} finally { foreach ($name in $before.Keys) { [Environment]::SetEnvironmentVariable($name, $before[$name]) } }
$changed = @(& git -C $out diff --numstat $accepted HEAD)
if ($changed.Count -ne $files.Count -or ($changed | Where-Object { $_ -notmatch '^1\t1\t' }) -or @(& git -C $out status --porcelain).Count -ne 0) { throw 'More than the version changed.' }
[pscustomobject]@{ source = $out; commit = (& git -C $out rev-parse HEAD).Trim(); accepted = $accepted; agent = $new.agent; companion = $new.companion }
