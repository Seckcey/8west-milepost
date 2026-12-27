# Execute the actual recipe in a disposable synthetic root, never Windows Temp.
param([string]$EvidenceDirectory = '')
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5) { throw 'Requires Windows PowerShell 5.1' }
$assembly = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../agent/EightWestAgent/bin/Release/net48/EightWestAgent.exe'))
if (-not (Test-Path -LiteralPath $assembly)) { throw 'Build the unchanged agent in Release before this test' }
$null = [Reflection.Assembly]::LoadFrom($assembly)
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('westy-temp-test-' + [Guid]::NewGuid().ToString('N'))
$source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../resources/customer_system_temp.ps1'))
if (-not $source.Contains("`$root = 'C:\Windows\Temp'") -or -not $source.Contains("@('C:\', 'C:\Windows', `$root)")) { throw 'Fixture substitution anchor changed' }
$null = New-Item -ItemType Directory -Path (Join-Path $fixture 'Windows/Temp') -Force
$target = Join-Path $fixture 'Windows/Temp'
$source = $source.Replace("`$root = 'C:\Windows\Temp'", "`$root = '$target'").Replace("@('C:\', 'C:\Windows', `$root)", "@('$fixture', '$(Join-Path $fixture 'Windows')', `$root)")
$source = $source.Replace("'Temporary-file operation could not complete. Support review required.'", "(`$_.Exception.Message + ' at ' + `$_.InvocationInfo.ScriptLineNumber)")
# Script files go to a folder of this test. TEMP can have an 8.3 spelling, which the folder check refuses. The encoded way is that of older Agents.
$flags = [Reflection.BindingFlags]'NonPublic,Public,Static'
$types = [EightWest.Agent.JobRunner].Assembly
$rootSeam = $types.GetType('EightWest.Agent.ProtectedRuntimeStaging').GetField('RootDirectoryOverrideForTests', $flags)
$waySeam = $types.GetType('EightWest.Agent.ScriptFile').GetField('PolicyBlocksForTests', $flags)
if (-not $rootSeam -or -not $waySeam) { throw 'The test seams of the agent changed' }
$scripts = Join-Path ([Environment]::GetFolderPath('LocalApplicationData') + '\Temp') ('mp-temp-wire-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $scripts
$rootSeam.SetValue($null, $scripts)
function Assert($condition, $message) { if(-not $condition){throw $message}; Write-Output "PASS $message" }
function Run-Recipe($mode, $preview = $null, $hook = '', $legacy = $false, $stream = '') {
    $cutoff=[string]$preview.cutoff;if($preview.cutoff -is [DateTime]){$cutoff=$preview.cutoff.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}
    $text=$source.Replace('__MODE__',$mode).Replace('__CUTOFF__',$cutoff).Replace('__MANIFEST__',[string]$preview.manifest_sha256)
    if($hook){$text=$text.Replace('    # No file is deleted unless', $hook + "`n    # No file is deleted unless")}
    if($legacy){$text=$text.Replace("`$ProgressPreference = 'SilentlyContinue'", "`$ProgressPreference = 'Continue'")}
    # Reproduce first-use progress at the actual import point, after preferences.
    $text=$text.Replace('Add-Type -TypeDefinition', "Write-Progress -Activity 'Preparing modules for first use.' -Completed`n"+$stream+"`nAdd-Type -TypeDefinition")
    $started=[DateTime]::UtcNow
    # A negative control in the way of older Agents, which mix progress into the output.
    $waySeam.SetValue($null, [bool]$legacy)
    $result=[EightWest.Agent.JobRunner]::Execute('powershell',$text)
    $way=if($legacy){'encoded'}else{'file'}
    if($result.Launch.Way -ne $way){throw "started as '$($result.Launch.Way)', not as '$way': $($result.Output)"}
    return @{code=$result.ExitCode;text=$result.Output;started=$started}
}
function Old-File($name,$body='synthetic') {
    $p=Join-Path $target $name;[IO.File]::WriteAllText($p,$body);[IO.File]::SetLastWriteTimeUtc($p,[DateTime]::UtcNow.AddDays(-10));return $p
}
function Save-Wire($name,$wire) {
    if(-not $EvidenceDirectory){return}
    $null=New-Item -ItemType Directory -Path $EvidenceDirectory -Force
    $record=@{status=$(if($wire.code -eq 0){'done'}else{'error'});exit_code=$wire.code;picked_at=$wire.started.ToString('yyyy-MM-dd HH:mm:ss');output=$wire.text}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory ($name+'.json')),($record|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
}
try {
    $old=Old-File 'eligible.tmp';$fresh=Join-Path $target 'fresh.tmp';[IO.File]::WriteAllText($fresh,'fresh')
    $before=Run-Recipe 'preview' $null '' $true
    $mixedRejected=$false;try{$null=ConvertFrom-Json -InputObject $before.text}catch{$mixedRejected=$true}
    Assert ($before.code -eq 0 -and $before.text.Contains('#< CLIXML') -and $mixedRejected) 'legacy producer reproduces exit-zero progress contamination through actual JobRunner'
    $after=Run-Recipe 'preview'
    $cleanPreview=ConvertFrom-Json -InputObject $after.text
    Assert ($after.code -eq 0 -and -not $after.text.Contains('CLIXML') -and $cleanPreview.eligible_files -eq 1) 'corrected producer emits one valid preview document through actual JobRunner'
    $warning=Run-Recipe 'preview' $null '' $false "Write-Warning 'Synthetic warning'"
    $errorWire=Run-Recipe 'preview' $null '' $false "Write-Error 'Synthetic error' -ErrorAction Continue"
    Assert ($warning.text.Contains('Synthetic warning') -and $errorWire.text.Contains('Synthetic error')) 'progress suppression preserves warning and error streams'
    foreach($entry in @{before=$before;after=$after;warning=$warning;error=$errorWire}.GetEnumerator()){Save-Wire $entry.Key $entry.Value}
    $null=New-Item -ItemType Directory -Path (Join-Path $target 'nested')
    $nested=Join-Path $target 'nested/keep.tmp';[IO.File]::WriteAllText($nested,'keep');[IO.File]::SetLastWriteTimeUtc($nested,[DateTime]::UtcNow.AddDays(-10))
    $active=Old-File 'active.tmp';$lock=[IO.File]::Open($active,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $hard=Old-File 'hard.tmp';$null=New-Item -ItemType HardLink -Path (Join-Path $target 'hard2.tmp') -Target $hard
    $large=Old-File 'large.tmp';$f=[IO.File]::OpenWrite($large);$f.SetLength(16777217);$f.Dispose();[IO.File]::SetLastWriteTimeUtc($large,[DateTime]::UtcNow.AddDays(-10))
    $first=Run-Recipe 'preview';Assert ($first.code -eq 0) ('preview succeeds: '+$first.text)
    $preview=$first.text|ConvertFrom-Json
    Assert ($preview.eligible_files -eq 1) 'preview skips fresh, active, hard-linked, large and nested files'
    Assert (Test-Path -LiteralPath $old) 'preview performs no deletion'
    [IO.File]::WriteAllText($old,'changed');[IO.File]::SetLastWriteTimeUtc($old,[DateTime]::UtcNow.AddDays(-10))
    $changed=Run-Recipe 'cleanup' $preview;Assert ($changed.code -ne 0 -and (Test-Path -LiteralPath $old)) 'changed inventory refuses cleanup without deletion'
    Save-Wire 'failed_cleanup' $changed
    $next=Run-Recipe 'preview';$preview=$next.text|ConvertFrom-Json
    # Handles must prevent path swapping after manifest calculation, before delete.
    $escaped=Join-Path $fixture 'renamed';$hook="    try { [IO.Directory]::Move('$target','$escaped'); throw 'UNSAFE_RENAME_SUCCEEDED' } catch { if (`$_.Exception.Message -eq 'UNSAFE_RENAME_SUCCEEDED') { throw } }"
    $clean=Run-Recipe 'cleanup' $preview $hook;Assert ($clean.code -eq 0) ('exact cleanup succeeds: '+$clean.text)
    $receipt=$clean.text|ConvertFrom-Json
    Save-Wire 'cleanup' $clean
    Assert ($receipt.deleted_files -eq 1 -and -not(Test-Path -LiteralPath $old)) 'exact approved ordinary file removed by handle'
    Assert ((Test-Path -LiteralPath $active) -and (Test-Path -LiteralPath $fresh) -and (Test-Path -LiteralPath $hard) -and (Test-Path -LiteralPath $large) -and (Test-Path -LiteralPath $nested)) 'excluded files remain intact'
    Assert ((Test-Path -LiteralPath $target) -and -not(Test-Path -LiteralPath $escaped)) 'held parent handles prevent path-swap race'
    $lock.Dispose();$lock=$null
    # A root junction must fail closed even if it contains eligible ordinary files.
    $junction=Join-Path $fixture 'Windows/LinkedTemp';$null=New-Item -ItemType Junction -Path $junction -Target $target
    $ordinarySource=$source;$source=$source.Replace("`$root = '$target'", "`$root = '$junction'")
    $linked=Run-Recipe 'preview';Assert ($linked.code -ne 0) 'linked root refused'
    $source=$ordinarySource
    # Cap validation is performed against real files, not source-string assertions.
    for($i=0;$i -lt 205;$i++){$null=Old-File ('cap-'+$i+'.tmp')}
    $cap=Run-Recipe 'preview';$bounded=$cap.text|ConvertFrom-Json
    Assert ($cap.code -eq 0 -and $bounded.eligible_files -le 200 -and $bounded.bounded) 'preview enforces 200-file bound'
    Assert (-not $cap.text.Contains($fixture)) 'public receipt contains no local filenames or paths'
} finally {
    if($lock){$lock.Dispose()}
    if(Test-Path -LiteralPath $scripts){Remove-Item -LiteralPath $scripts -Recurse -Force}
    # Remove junction non-recursively first, then only the verified synthetic root.
    if($junction -and (Test-Path -LiteralPath $junction)){[IO.Directory]::Delete($junction)}
    $resolved=[IO.Path]::GetFullPath($fixture)
    $allowed=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\westy-temp-test-'
    if(-not $resolved.StartsWith($allowed,[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe fixture cleanup path'}
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
