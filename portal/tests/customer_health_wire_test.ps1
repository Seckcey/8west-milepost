# Run the server-owned recipe through the agent, both from a script file and as an encoded command, and Windows PowerShell 5.1.
# Synthetic CIM/service functions emit first-use progress; no host settings or services change.
param([string]$EvidenceDirectory = '')
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5) {
    throw 'This wire regression requires Windows PowerShell 5.1'
}
function Assert($condition, $message) {
    if (-not $condition) { throw $message }
    Write-Output "PASS $message"
}
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../lib/customer_device_recipes.php')).Replace("`r`n", "`n")
$match = [regex]::Match($source, '(?ms)^\s*\$probe = <<<''PS''\n(?<script>.*?)\nPS;')
Assert $match.Success 'extracts the actual shared health and verification recipe'
$recipe = $match.Groups['script'].Value
$assembly = Join-Path $PSScriptRoot '../../agent/EightWestAgent/bin/Release/net48/EightWestAgent.exe'
if (-not (Test-Path -LiteralPath $assembly)) { throw 'Build the unchanged agent in Release before this test' }
$null = [Reflection.Assembly]::LoadFrom([IO.Path]::GetFullPath($assembly))
$fixture = @'
function Get-CimInstance {
  param([string]$ClassName, [string]$Filter)
  Write-Progress -Activity 'Preparing modules for first use.' -Completed
  if ($ClassName -eq 'Win32_OperatingSystem') {
    [pscustomobject]@{SystemDrive='C:'; FreePhysicalMemory=4194304L; TotalVisibleMemorySize=16777216L}
  } elseif ($ClassName -eq 'Win32_LogicalDisk' -and $Filter -eq "DeviceID='C:'") {
    [pscustomobject]@{FreeSpace=50L; Size=100L}
  } else { throw 'Unexpected CIM request' }
}
function Get-Service {
  param([string]$Name, [string]$ErrorAction)
  Write-Progress -Activity 'Preparing modules for first use.' -Completed
  if ($Name -ne 'Spooler') { throw 'Unexpected service request' }
  [pscustomobject]@{Status='Running'}
}
'@
# Script files go to a folder of this test. TEMP can have an 8.3 spelling, which the folder check refuses. The encoded way is that of older Agents, and of a computer whose Group Policy blocks script files.
$flags = [Reflection.BindingFlags]'NonPublic,Public,Static'
$types = [EightWest.Agent.JobRunner].Assembly
$rootSeam = $types.GetType('EightWest.Agent.ProtectedRuntimeStaging').GetField('RootDirectoryOverrideForTests', $flags)
$waySeam = $types.GetType('EightWest.Agent.ScriptFile').GetField('PolicyBlocksForTests', $flags)
if (-not $rootSeam -or -not $waySeam) { throw 'The test seams of the agent changed' }
$scripts = Join-Path ([Environment]::GetFolderPath('LocalApplicationData') + '\Temp') ('mp-health-wire-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $scripts
$rootSeam.SetValue($null, $scripts)
function Run-Health([string]$payload, [string]$setup = $fixture, [bool]$encoded = $false) {
    $waySeam.SetValue($null, $encoded)
    $result = [EightWest.Agent.JobRunner]::Execute('powershell', $setup + "`n" + $payload)
    $way = if ($encoded) { 'encoded' } else { 'file' }
    if ($result.Launch.Way -ne $way) { throw "started as '$($result.Launch.Way)', not as '$way': $($result.Output)" }
    return $result
}
try {
# Removing only the fix is a negative control through the real merged stdout/stderr callbacks.
$legacy = $recipe.Replace("`$ProgressPreference = 'SilentlyContinue'`n", '')
Assert ($legacy -ne $recipe) 'negative control removes only progress suppression'
$before = Run-Health $legacy $fixture $true
Assert ($before.Success -and $before.ExitCode -eq 0 -and $before.Output.Contains('#< CLIXML') -and $before.Output.Contains('Preparing modules for first use.')) 'old recipe reproduces exit-zero CLIXML contamination through JobRunner'
$mixedRejected = $false
try { $null = ConvertFrom-Json -InputObject $before.Output } catch { $mixedRejected = $true }
Assert $mixedRejected 'mixed progress and JSON is not a single JSON document'
$plain = Run-Health $legacy
Assert ($plain.ExitCode -eq 0 -and -not $plain.Output.Contains('CLIXML') -and (ConvertFrom-Json -InputObject $plain.Output).version -eq 2) 'from a file progress never mixes with the JSON, even in the old recipe'

foreach ($encoded in $true, $false) {
$started = [DateTime]::UtcNow
$after = Run-Health $recipe $fixture $encoded
Assert ($after.Success -and $after.ExitCode -eq 0) 'corrected recipe completes through the runner'
$result = ConvertFrom-Json -InputObject $after.Output
Assert (-not $after.Output.Contains('CLIXML') -and -not $after.Output.Contains('<Objs') -and $after.Output.Length -le 2048) 'progress suppression leaves bounded JSON without stripping any output'
$keys = @($result.PSObject.Properties.Name | Sort-Object) -join ','
Assert ($keys -eq 'memory_available_bytes,memory_total_bytes,memory_used_percent,observed_at,spooler,system_disk_free_percent,version') 'wire contains exactly the version-two health fields'
Assert ($result.version -eq 2 -and $result.memory_used_percent -eq 75 -and $result.memory_total_bytes -eq 17179869184 -and $result.memory_available_bytes -eq 4294967296 -and $result.system_disk_free_percent -eq 50 -and $result.spooler -eq 'running') 'the actual recipe calculates and preserves synthetic health measurements'
$observed = [DateTime]::ParseExact($result.observed_at, 'yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
Assert ($observed -ge $started.AddSeconds(-1) -and $observed -le [DateTime]::UtcNow.AddSeconds(1)) 'the result is a new observation from this invocation'

$failureFixture = $fixture.Replace("[pscustomobject]@{SystemDrive='C:'; FreePhysicalMemory=4194304L; TotalVisibleMemorySize=16777216L}", "throw 'Synthetic CIM failure'")
$failed = Run-Health $recipe $failureFixture $encoded
Assert (-not $failed.Success -and $failed.ExitCode -eq 1 -and $failed.Output.Trim() -eq 'Health checks could not complete.') 'CIM failure remains a failed operation with no successful health JSON'
$errorFixture = $fixture.Replace("[pscustomobject]@{Status='Running'}", "Write-Error 'Synthetic nonterminating error' -ErrorAction Continue; [pscustomobject]@{Status='Running'}")
$errorWire = Run-Health $recipe $errorFixture $encoded
Assert ($errorWire.Output.Contains('Synthetic nonterminating error') -and $errorWire.Output.Contains('CLIXML') -eq $encoded) 'progress suppression does not hide an error stream accompanying JSON'
}

if ($EvidenceDirectory) {
    $null = New-Item -ItemType Directory -Path $EvidenceDirectory -Force
    $utf8 = New-Object Text.UTF8Encoding($false)
    foreach ($entry in @{before=$before; after=$after; failed=$failed; error=$errorWire}.GetEnumerator()) {
        $wire = @{status=$(if ($entry.Value.Success) {'done'} else {'error'}); exit_code=$entry.Value.ExitCode; picked_at=$started.ToString('yyyy-MM-dd HH:mm:ss'); output=$entry.Value.Output}
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory ($entry.Key + '.json')), ($wire | ConvertTo-Json -Compress), $utf8)
    }
}
} finally {
    if (Test-Path -LiteralPath $scripts) { Remove-Item -LiteralPath $scripts -Recurse -Force }
}
