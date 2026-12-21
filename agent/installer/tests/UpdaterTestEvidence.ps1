# Helpers for the disposable runner only. The ledger contains versions, counts and timestamps.
function Protect-ProofText([string]$Text) {
    foreach ($value in @($enrollment, $replacementKey, $env:MP_UPDATER_FIXTURE_TOKEN)) {
        if ($value) { $Text = $Text.Replace($value, '[redacted]') }
    }
    if ($FailureEvidence -and !$enrollment) { $Text = $Text -replace '(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])', '[redacted]' }
    $Text = $Text -replace '(?i)("(?:[^"]*token|LastGoodEnrollKey|EnrollKey|enrollment_key|TerminalKey|RustDeskRelayKey)"\s*:\s*")[^"]*(")', '$1[redacted]$2'
    $Text = $Text -replace '(?i)(Bearer\s+)[^\s",<>]+', '$1[redacted]'
    return ($Text -replace '(?i)(https?://[^\s?"<>]+)\?[^\s"<>]+', '$1?[redacted]')
}
function Pass-Proof([string]$Id, [string]$Detail) {
    if ($watch -and $watch.Failure) { throw $watch.Failure }
    [IO.File]::WriteAllText((Join-Path $root "$Id.pass"), $Detail)
    $passed[$Id] = $Detail
    Write-Host "PASS $Id. $Detail"
}
function Fail-Proof([string]$Id, [string]$Message) {
    $reason = Protect-ProofText $Message
    if ($failed.ContainsKey($Id)) { $reason = "$($failed[$Id]) $reason" }
    $failed[$Id] = $reason
    [IO.File]::WriteAllText((Join-Path $root "$Id.fail"), $reason)
    Write-Host "FAIL $Id. $reason"
    Show-ProofEvidence
}
function Show-ProofEvidence {
    function Evidence([string]$Label, [scriptblock]$Read) {
        try {
            $detail = @(& $Read) -join [Environment]::NewLine
            if (!$detail) { $detail = '(absent)' }
        } catch { $detail = 'Unavailable. ' + $_.Exception.Message }
        Write-Host (Protect-ProofText "$Label $detail")
    }
    Evidence 'Observed' { Observed }
    Evidence 'Agent log (last 120 lines)' { Get-Content -LiteralPath (Join-Path $vendor 'Agent/agent.log') -Tail 120 -ErrorAction Stop }
    Evidence 'State file' { [IO.File]::ReadAllText($statePath) }
    foreach ($name in $update,$heal) {
        Evidence "Task $name" {
            $t = Lookup $name
            if ($t) { "state=$($t.State) last result=$($t.LastTaskResult) last run=$($t.LastRunTime)"; $t.Xml }
        }
        Evidence "Operational events for $name since $($sinceProof.ToString('o'))" {
            $query = @{ LogName=$proofLog; StartTime=$sinceProof }
            try { $events = Get-WinEvent -FilterHashtable $query -Oldest -ErrorAction Stop }
            catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }; throw }
            foreach ($e in $events) {
                $raw = $e.ToXml()
                if (([xml]$raw).SelectSingleNode("//*[local-name()='Data' and @Name='TaskName' and text()='\$name']")) { $raw }
            }
        }
    }
}
function Show-ProofFailure([string]$Message) {
    $reason = Protect-ProofText $Message
    foreach ($id in $proofs) {
        if ($failed.ContainsKey($id)) { Write-Host "FAIL $id. $($failed[$id])" }
        elseif ($passed.ContainsKey($id)) { Write-Host "PASS $id. $($passed[$id])" }
        else { Write-Host "FAIL $id. $reason" }
    }
    Show-ProofEvidence
    if ([IO.Directory]::Exists($root)) { [IO.File]::WriteAllText((Join-Path $root 'diagnosed'), '') }
}
function Lookup([string]$Name) {
    try { return $folder.GetTask($Name) }
    catch { if ($_.Exception.GetBaseException().HResult -ne -2147024894) { throw }; return $null }
}
function TaskEvents([datetime]$Since, [string]$Name, [int[]]$Ids, [string]$Action) {
    try { $records = Get-WinEvent -FilterHashtable @{ LogName=$proofLog; StartTime=$Since; Id=$Ids } -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }; throw }
    foreach ($r in $records) {
        $eventXml = [xml]$r.ToXml()
        $data = $eventXml.Event.EventData.Data
        if (!@($data | Where-Object { $_.Name -eq 'TaskName' -and $_.'#text' -ceq "\$Name" }).Count) { continue }
        if ($Action -and !@($data | Where-Object { $_.Name -eq 'ActionName' -and [IO.Path]::GetFileName($_.'#text') -ieq $Action }).Count) { continue }
        $r.Id
    }
}
function Phase([string]$Name) {
    $tmp = Join-Path $root 'phase.tmp'
    [IO.File]::WriteAllText($tmp, $Name, [Text.Encoding]::ASCII)
    [IO.File]::Move($tmp, (Join-Path $root 'phase'), $true)
}
function Events([string]$Stage, [string]$Kind) {
    $path = Join-Path $root 'events.jsonl'
    if (![IO.File]::Exists($path)) { return }
    $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    $reader = [IO.StreamReader]::new($stream)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if (!$line.EndsWith('}')) { continue }
            $entry = $line | ConvertFrom-Json
            if ($entry.phase -ceq $Stage -and (!$Kind -or $entry.kind -ceq $Kind)) { $entry }
        }
    } finally { $reader.Dispose() }
}
function Wait-For([string]$Description, [scriptblock]$Check, [int]$Seconds = 180) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($watch -and $watch.Failure) { throw $watch.Failure }
        if (& $Check) { return }
        Start-Sleep -Milliseconds 400
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timed out after $Seconds seconds waiting for $Description. $(Observed)"
}
function State { if ([IO.File]::Exists($statePath)) { Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json } }
function Field($Object, [string]$Name) { if ($Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name } }
function Observed {
    $phasePath = Join-Path $root 'phase'
    $stage = if ([IO.File]::Exists($phasePath)) { [IO.File]::ReadAllText($phasePath) } else { 'setup' }
    $rows = @(Events $stage)
    $counts = @($rows | Group-Object kind | ForEach-Object { "$($_.Name)=$($_.Count)" })
    $beats = @($rows | Where-Object kind -eq heartbeat | ForEach-Object version | Select-Object -Unique)
    $s = State
    $service = Get-Service EightWestAgent -ErrorAction SilentlyContinue
    $running = if ($service) { $service.Status } else { 'absent' }
    $task = Lookup $update
    $lastTask = if ($task) { "$($task.State)/$($task.LastTaskResult)" } else { 'absent' }
    $restartTask = Lookup $heal
    $lastRestart = if ($restartTask) { "$($restartTask.State)/$($restartTask.LastTaskResult)" } else { 'absent' }
    $onDisk = if ([IO.File]::Exists($exe)) { [Reflection.AssemblyName]::GetAssemblyName($exe).Version.ToString(3) } else { 'absent' }
    $knownMessages = @()
    $serviceLog = Join-Path $vendor 'Agent/agent.log'
    if ([IO.File]::Exists($serviceLog)) {
        # Extract only known phrases and numbers. A service log can also contain enrollments and URLs.
        $pattern = 'Task Scheduler returned error -?\d+|SelfHeal: on-disk binary [\d.]+ is NEWER than the running process [\d.]+|SelfHeal: already requested a self-restart for [\d.]+|SelfHeal: an update was launched recently|Self-heal requested a service restart|Updates and self-restart are on hold|The package signer is not accepted|Windows could not verify the file signature|The package size or hash differs|The package seal differs|The installer cache folder or file is not protected|The installer task did not start'
        $knownMessages = @(Get-Content -LiteralPath $serviceLog -Tail 150 | Select-String -Pattern $pattern -AllMatches |
            ForEach-Object { $_.Matches | ForEach-Object Value } | Select-Object -Last 5)
    }
    $receipts = @(ReceiptFiles '*' | ForEach-Object { "$($_.Name)=$(ReceiptCode $_)" })
    "Phase=$stage service=$running image=$onDisk events=[$($counts -join ', ')] heartbeat versions=[$($beats -join ', ')] target=$(Field $s LastUpdateAttemptVersion) verify failures=$(Field $s VerifyFailCount) cache directories=$(@(Dirs).Count) update=$lastTask self-heal=$lastRestart receipts=[$($receipts -join ', ')] agent=[$($knownMessages -join ', ')]"
}
function Dirs { if ([IO.Directory]::Exists($cache)) { Get-ChildItem -LiteralPath $cache -Directory } }
function Beat([string]$Stage, [string]$Version) { @(Events $Stage heartbeat | Where-Object version -ceq $Version).Count -gt 0 }
function Wait-CoreModules([string]$Stage, [string]$Version) {
    Wait-For "version $Version to report both pinned modules ready" {
        @(Events $Stage heartbeat | Where-Object { $_.version -ceq $Version -and $_.modules_ready }).Count -gt 0
    } 600
}
function IsRunning {
    $service = Get-Service EightWestAgent -ErrorAction SilentlyContinue
    return $service -and $service.Status -eq 'Running'
}
function ReceiptFiles([string]$Target) {
    $dir = Join-Path $vendor 'Agent/UpdateResults'
    if ([IO.Directory]::Exists($dir)) { Get-ChildItem -LiteralPath $dir -File -Filter "msi-$Target-*.exit" }
}
function ReceiptCode($File) {
    if ($File.Length -eq 0) { return 'empty' }
    $value = [IO.File]::ReadAllText($File.FullName).Trim()
    if ($value -cmatch '^-?[0-9]{1,10}$') { return [long]$value }
    return 'invalid'
}
function Receipt([string]$Target) {
    $files = @(ReceiptFiles $Target)
    if ($files.Count -eq 1) { ReceiptCode $files[0] }
}
function ZeroReceipt([string]$Target) {
    $files = @(ReceiptFiles $Target)
    if ($files.Count -eq 1 -and [IO.File]::ReadAllText($files[0].FullName) -cmatch '\A0(?:\r?\n)?\z') { return $files[0] }
}
function Msi([string[]]$Arguments) {
    $p = Start-Process msiexec.exe -ArgumentList $Arguments -WindowStyle Hidden -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Fixture installation or removal returned $($p.ExitCode)." }
}
function Install-Fixture([string]$Media) {
    Msi @('/i',('"{0}"' -f (Join-Path $root $Media)),'/qn','/norestart',"PORTAL=https://127.0.0.1:$port","ENROLLKEY=$enrollment")
    $script:installed = $true
    if ($Media -eq 'baseline/agent-template-core.msi') {
        Assert-InstallerReceipt (Join-Path $root $Media) $versionB
    }
}
function Remove-Product([switch]$AllowAbsent) {
    if (!$script:installed -and !$AllowAbsent) { return }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    try { $products = @($installer.RelatedProducts('{7B3F2A14-9C6E-4D2B-AE51-8F0C2D6A1E90}')) }
    finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer) }
    if ($AllowAbsent -and $products.Count -eq 0) { $script:installed = $false; return }
    if ($products.Count -ne 1 -or $products[0] -notmatch '^\{[A-Fa-f0-9-]{36}\}$') { throw "Expected one installed fixture product, found [$($products -join ', ')]." }
    Msi @('/x',$products[0],'/qn','/norestart')
    $script:installed = $false
    if (Get-Service EightWestAgent -ErrorAction SilentlyContinue) { throw 'The fixture service still exists.' }
}
function Fresh-Data([switch]$AllowAbsent) {
    Remove-Product -AllowAbsent:$AllowAbsent
    # The fixture verified this exact directory was absent before its first installation.
    $parent = [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    $archive = [IO.Path]::GetFullPath((Join-Path $parent ('milepost-updater-test-' + [guid]::NewGuid().ToString('N'))))
    if ([IO.Path]::GetDirectoryName($vendor) -ine $parent -or [IO.Path]::GetFileName($vendor) -cne '8WestIT' -or
        [IO.Path]::GetDirectoryName($archive) -ine $parent -or (Test-Path -LiteralPath $archive)) { throw 'Unexpected trial directory.' }
    if ([IO.Directory]::Exists($vendor)) { [IO.Directory]::Move($vendor, $archive) }
}
function Assert-Task($Task, [string[]]$Commands, [string[]]$Arguments) {
    $xml = [xml]$Task.Xml
    $ns = [Xml.XmlNamespaceManager]::new($xml.NameTable)
    $ns.AddNamespace('t','http://schemas.microsoft.com/windows/2004/02/mit/task')
    $actions = $xml.SelectNodes('/t:Task/t:Actions/*',$ns)
    if ($actions.Count -ne $Commands.Count -or $xml.SelectSingleNode('/t:Task/t:Triggers/*',$ns)) { throw "Unexpected task actions ($($actions.Count)) or triggers ($($Task.Definition.Triggers.Count))." }
    for ($i=0; $i -lt $actions.Count; $i++) {
        if ($actions[$i].LocalName -cne 'Exec' -or $actions[$i].Command -ine (Join-Path ([Environment]::SystemDirectory) $Commands[$i]) -or
            $actions[$i].Arguments -cne $Arguments[$i]) { throw "Action $i was $($actions[$i].LocalName) $($actions[$i].Command) $($actions[$i].Arguments)." }
    }
    $p = $xml.Task.Principals.Principal
    $settings = $Task.Definition.Settings
    if ($p.UserId -notin 'S-1-5-18','SYSTEM' -or $p.RunLevel -ne 'HighestAvailable' -or $settings.ExecutionTimeLimit -ne 'PT1H' -or
        !$settings.AllowDemandStart) { throw "Task principal=$($p.UserId), level=$($p.RunLevel), limit=$($settings.ExecutionTimeLimit), demand=$($settings.AllowDemandStart)." }
    foreach ($k in 'DisallowStartIfOnBatteries','StopIfGoingOnBatteries','RunOnlyIfIdle','RunOnlyIfNetworkAvailable') {
        if ($settings.$k) { throw "Task condition $k is on." }
    }
    $sddl = $Task.GetSecurityDescriptor(7)
    Write-Host "Registered $($Task.Name) access: $sddl"
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    $allowed = @('S-1-5-18','S-1-5-32-544')
    if (!$sd.Owner -or $sd.Owner.Value -notin $allowed -or $null -eq $sd.DiscretionaryAcl -or
        !$sd.ControlFlags.HasFlag([Security.AccessControl.ControlFlags]::DiscretionaryAclPresent)) { throw "Unexpected owner or DACL in $sddl." }
    $rights = @{}
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace.AceType -ne 'AccessAllowed' -or $ace.SecurityIdentifier.Value -notin $allowed -or $ace.IsInherited -or
            $ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::InheritOnly)) { throw "Unexpected ACE in $sddl." }
        $id = $ace.SecurityIdentifier.Value
        $rights[$id] = ([long]$rights[$id] -bor $ace.AccessMask)
    }
    foreach ($id in $allowed) {
        # Scheduler may expand generic all to the file full-control mask in its stored descriptor.
        if (!(($rights[$id] -band 0x10000000) -or (($rights[$id] -band 0x1f01ff) -eq 0x1f01ff))) {
            throw "Missing full task access for $id in $sddl."
        }
    }
}
Add-Type -TypeDefinition @'
using System;
using System.IO;
public sealed class UpdaterFileWitness : IDisposable {
    readonly FileSystemWatcher watcher;
    readonly string prefix;
    public volatile string Failure;
    public UpdaterFileWitness(string parent, string vendor) {
        prefix = vendor + Path.DirectorySeparatorChar;
        watcher = new FileSystemWatcher(parent);
        watcher.NotifyFilter = NotifyFilters.FileName;
        watcher.InternalBufferSize = 65536;
        watcher.IncludeSubdirectories = true;
        watcher.Created += (s,e) => Inspect(e.FullPath);
        watcher.Renamed += (s,e) => Inspect(e.FullPath);
        watcher.Error += (s,e) => Failure = "File creation evidence was lost.";
        watcher.EnableRaisingEvents = true;
    }
    void Inspect(string path) {
        if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            (path.EndsWith(".cmd",StringComparison.OrdinalIgnoreCase) || path.EndsWith(".xml",StringComparison.OrdinalIgnoreCase)))
            Failure = "A command or task definition file appeared: " + Path.GetFileName(path);
    }
    public void Dispose() { watcher.Dispose(); }
}
'@
