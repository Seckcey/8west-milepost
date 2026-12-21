# Exercises the installed-product job's log and registry assertions without installing an MSI.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/DirectMsiDiagnostics.ps1"
$fixtureKey = 'a' * 64
$instruction = 'k1z-' + ('w' * 26)
$digest = 'b' * 64
$unknown = 'c' * 64
$publicDigests = @{ $digest = 'fixture public digest' }
$prefix = 'MSI (s) (8C:20) [03:31:36:372]: '
$command = $prefix + 'Command Line: ENROLLTOKEN=**********'
$property = 'Property(S): ENROLLTOKEN = **********'
$write = $prefix + "Executing op: RegAddValue(Name=EnrollToken,Value=$instruction,)"
$tempLog = [IO.Path]::GetTempFileName()

function Check-LogCase([string]$Name, [string]$Phase, [string[]]$Lines, [string[]]$Expected, [bool]$ShouldPass) {
    [IO.File]::WriteAllLines($tempLog, $Lines, [Text.Encoding]::Unicode)
    $receipt = [Collections.Generic.List[string]]::new()
    $passed = $true
    try { Assert-Log $tempLog $Phase 6>&1 | ForEach-Object { $receipt.Add([string]$_) } }
    catch { $passed = $false; $receipt.Add($_.Exception.Message) }
    $log = $receipt -join [Environment]::NewLine
    if ($log -imatch $fixtureKey -or $log -imatch $instruction) { throw "$Name disclosed a fixture credential in its diagnostic." }
    if ($passed -ne $ShouldPass) { throw "$Name expected pass=$ShouldPass. Diagnostic: $log" }
    foreach ($item in $Expected) {
        if (!$log.Contains($item)) { throw "$Name missing expected diagnostic [$item]. Diagnostic: $log" }
    }
    Write-Host "PASS $Name"
}

try {
    Check-LogCase 'receipt staging logs only the placeholder' named @(
        'Executing op: RegAddValue(Name=ReceiptSource,Value=pending,)') @() $true
    Check-LogCase 'receipt path never repeated in diagnostics' named @(
        "Executing op: RegAddValue(Name=ReceiptSource,Value=Milepost-$instruction.msi,)") @('Receipt source leaked') $false
    Check-LogCase 'property positive controls and named public digest' property @($command,$property,$write,"seal=$digest") @(
        'Row 14 token at line 3','64-hex at line 4 = fixture public digest','1 masked command line(s), 1 masked ENROLLTOKEN property dump line(s)') $true
    Check-LogCase 'all token leaks and unknown digests are reported together and masked' property @(
        $command.Replace('**********',$instruction.ToUpperInvariant()),$property.Replace('**********',$instruction),
        $write,"extra=$instruction $fixtureKey $unknown") @('Row 14 token at line 1','Row 14 token at line 2',
        'Row 14 token at line 3','Row 14 token at line 4','exposed token in command line at line 1',
        'exposed token in ENROLLTOKEN property dump at line 2',"extra=<ENROLLTOKEN> <ENROLLKEY> $unknown",
        'unrecognized 64-hex value at line 4','found 4 in 4 verbose MSI log lines') $false
    Check-LogCase 'missing command line' property @($property,$write) @('missing MSI command line in 2') $false
    Check-LogCase 'a hidden-property list is not an ENROLLTOKEN dump' property @($command,'Property(S): MsiHiddenProperties = ENROLLTOKEN',$write) @('missing ENROLLTOKEN property dump in 3') $false
    Check-LogCase 'missing registry write' property @($command,$property) @('found 0 in 2') $false
    Check-LogCase 'duplicate registry writes' property @($command,$write,$property,$write) @('found 2 in 4') $false
    Check-LogCase 'wrong registry name' property @($command,$property,$write.Replace('Name=EnrollToken','Name=Other')) @(
        'expected only the EnrollToken registry write at line 3','Name=Other,Value=<ENROLLTOKEN>') $false
    Check-LogCase 'extra data on the matching write' property @($command,$property,"$write $instruction") @('registry write at line 3') $false
    foreach ($phase in 'named','suffix','empty') {
        $pathLine = if ($phase -eq 'empty') { 'OriginalDatabase=Milepost.msi' } else { "OriginalDatabase=Milepost-$instruction (1).msi" }
        Check-LogCase "$phase permits path and public digest" $phase @($pathLine,"seal=$digest") @('64-hex at line 2 = fixture public digest') $true
    }
    foreach ($phase in 'named','suffix','property','empty') {
        Check-LogCase "$phase refuses exact fixture key even within longer text" $phase @($command,$property,$write,"value=0$($fixtureKey.ToUpperInvariant())0") @(
            'fixture enrollment key at line 4','value=0<ENROLLKEY>0') $false
    }
    Check-LogCase 'a known prefix cannot authorize a longer hex run' empty @("value=$($digest)0") @('unrecognized 64-hex value at line 1') $false

    function FixtureKey([string]$Name, [hashtable]$Values, [hashtable]$Children) {
        $key = [pscustomobject]@{Name=$Name; Values=$Values; Children=$Children}
        $key | Add-Member ScriptMethod GetValueNames { @($this.Values.Keys) }
        $key | Add-Member ScriptMethod GetValue { param($n,$default,$options) ,$this.Values[$n] }
        $key | Add-Member ScriptMethod GetSubKeyNames { @($this.Children.Keys) }
        $key | Add-Member ScriptMethod OpenSubKey { param($n) $this.Children[$n] }
        $key | Add-Member ScriptMethod Dispose {}
        return $key
    }
    $child = FixtureKey 'HKLM\fixture\child' @{binary=[Text.Encoding]::Unicode.GetBytes($fixtureKey); $fixtureKey=$instruction} @{}
    $key = FixtureKey 'HKLM\fixture' @{seal=$digest; detail=@('first line',"second=$unknown")} @{child=$child}
    $problems = [Collections.Generic.List[string]]::new()
    $identified = (Test-RegistryValues $key $problems 6>&1) -join ' '
    $findings = $problems -join ' '
    foreach ($expected in 'registry HKLM\fixture\detail line 2','registry HKLM\fixture\child\binary line 2',
        'registry value name HKLM\fixture\child\<ENROLLKEY> line 1') {
        if (!$findings.Contains($expected)) { throw "Registry scan missed [$expected]." }
    }
    if ($problems.Count -ne 3 -or $findings -imatch $fixtureKey -or $findings -imatch $instruction -or
        !$identified.Contains('64-hex at registry HKLM\fixture\seal line 1 = fixture public digest')) {
        throw 'Registry diagnostics did not identify the public digest and three masked findings.'
    }
    Write-Host 'PASS nested registry names, binary data, multiple strings and public digest provenance'
} finally { Remove-Item -LiteralPath $tempLog }
