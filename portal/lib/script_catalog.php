<?php
/**
 * Milepost — Script Library v1.3: the BUILT-IN SCRIPT CATALOG (code-defined, copy-on-import).
 *
 * A curated, versioned catalog of common operational scripts, defined HERE in code (the repository is
 * the source of truth — the future shared/multitenant "global library"), and imported into the database
 * script library only by an explicit admin action on script_catalog.php.
 *
 * HARD BOUNDARIES (mirror Phase 4A containment — see docs/SCRIPT_LIBRARY_V1_CATALOG.md):
 *   • The catalog is READ-ONLY at runtime: nothing here executes a script, enqueues a job, or contacts
 *     an agent. Import creates/updates rows in `scripts` ONLY.
 *   • Import NEVER touches `script_schedules`, `automations`, `jobs`, or any `is_enabled` column, and
 *     never calls a toggle/dispatch function. An imported script is inert library content; running or
 *     scheduling it goes through the existing, separately-gated surfaces.
 *   • Catalog entries are HUMAN-AUTHORED: imports set generated_by_ai=0 and ai_review_status='none'.
 *     `review_required` is still set for medium/high-risk entries (same policy the AI path applies).
 *   • Execution context every body is written for: the agent runs as SYSTEM, non-interactive
 *     (PowerShell via stdin, `-NoProfile -NonInteractive`), with a HARD 5-MINUTE timeout (JobRunner.cs).
 *     Long-running operations (SFC, DISM repair, AV scans) are launched DETACHED and report "started".
 *
 * The `scripts` table has no category column, so the category lives in the entry (for the import UI)
 * and in the imported name's prefix ("Maintenance — …"), which also groups the library list naturally.
 *
 * Catalog validation is database-free. Import writes through the supplied PDO. Binding a whole-computer
 * self-heal profile also checks that the current database supports its empty instance.
 *
 * PHASE 7 / T-1. `scripts` is a tenant-scoped table, so mp_catalog_import()'s four statements go
 * through the tenancy seam (tenant_prepare(), lib/tenancy.php). This file still requires NOTHING —
 * a require of tenancy.php would pull bootstrap.php in behind it and end the no-database property
 * above. Its one production caller, public/script_catalog.php, loads lib/auth.php (which requires
 * tenancy.php) long before it calls in here. A future caller that does not gets a loud
 * undefined-function fatal, which is the intended failure — never a silent unscoped write.
 */
declare(strict_types=1);

/** For refusal only. Editor whitespace must never broaden an approval. */
function mp_catalog_restart_restriction(string $body): ?string
{
    $normalize = static function (string $text): string {
        $lines = explode("\n", str_replace(["\r\n", "\r"], "\n", $text));
        return rtrim(implode("\n", array_map(static fn(string $line): string => rtrim($line, " \t"), $lines)), "\n");
    };
    static $restricted = [];
    if (!$restricted) {
        $catalog = array_column(mp_builtin_script_catalog(), 'body', 'key');
        foreach (['fix_restart_deferred', 'fix_restart_overdue'] as $key) $restricted[$key] = $normalize($catalog[$key]);
    }
    $copy = $normalize($body);
    foreach ($restricted as $key => $script) if (hash_equals($script, $copy)) return $key;
    return null;
}

/** Only this exact server-owned rule and catalog payload use a maintenance window for a restart. */
function mp_catalog_window_restart(string $rule, string $body): bool
{
    if ($rule !== 'custom_restart_overdue_days:Windows') return false;
    static $reviewed;
    $reviewed ??= array_column(mp_builtin_script_catalog(), 'body', 'key')['fix_restart_overdue'];
    return hash_equals($reviewed, $body);
}

/** Identify the reviewed low-disk repair for dispatch and historical observation. */
function mp_catalog_component_cleanup(string $rule, string $body): bool
{
    if ($rule !== 'custom_component_cleanup_due:C:') return false;
    static $reviewed;
    $reviewed ??= array_column(mp_builtin_script_catalog(), 'body', 'key')['fix_component_cleanup_low_disk'];
    return hash_equals($reviewed, $body);
}

/** Whole-computer alert rules and their only eligible helper scripts. */
const MP_DEVICE_WIDE_HELPERS = [
    'mem'=>'maint_memory_helper_restart', 'cpu'=>'maint_cpu_helper_restart',
    'baseline:mem'=>'maint_memory_helper_baseline', 'baseline:cpu'=>'maint_cpu_helper_baseline',
];

function mp_catalog_device_wide_metric(string $rule): ?string
{
    if (!isset(MP_DEVICE_WIDE_HELPERS[$rule])) return null;
    return str_starts_with($rule, 'baseline:') ? substr($rule, 9) : $rule;
}

function mp_catalog_device_wide_helper(string $rule, string $body): bool
{
    if (!isset(MP_DEVICE_WIDE_HELPERS[$rule])) return false;
    static $reviewed = [];
    $reviewed[$rule] ??= array_column(mp_builtin_script_catalog(), 'body', 'key')[MP_DEVICE_WIDE_HELPERS[$rule]];
    return hash_equals($reviewed[$rule], $body);
}

/** Category keys → display labels, in display order. */
function mp_catalog_categories(): array
{
    return [
        'maintenance' => 'Maintenance & cleanup',
        'diagnostics' => 'Diagnostics & info',
        'remediation' => 'Remediation & repair',
        'security'    => 'Security & compliance',
    ];
}

/** The complete list of additional Automatic Windows services Westy may start. */
const MP_RESTART_SERVICES = [
    'Audiosrv' => ['catalog_key'=>'fix_restart_audiosrv', 'label'=>'Windows Audio', 'symptom'=>'sound'],
    'WSearch' => ['catalog_key'=>'fix_restart_wsearch', 'label'=>'Windows Search', 'symptom'=>'search'],
];

function mp_catalog_restart_service_name(string $key): ?string
{
    foreach (MP_RESTART_SERVICES as $name=>$entry) {
        if ($entry['catalog_key'] === $key) return $name;
    }
    return null;
}

function mp_catalog_service_restart_body(string $name,string $label): string
{
    if (!preg_match('/\A[A-Za-z]{1,32}\z/', $name) || !preg_match('/\A[A-Za-z ]{1,40}\z/', $label)
        || (MP_RESTART_SERVICES[$name]['label'] ?? null) !== $label) {
        throw new InvalidArgumentException('Unknown or unsafe catalog service identity');
    }
    $template = <<<'SERVICE_PS'
$ProgressPreference = 'SilentlyContinue'
try {
  $service = Get-Service -Name __SERVICE__ -ErrorAction Stop
  $prestate = [ordered]@{ name = [string]$service.Name; status = [string]$service.Status; start_type = [string]$service.StartType }
  if ($prestate.name -cne '__SERVICE__' -or $prestate.status -cnotin 'Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused' -or $prestate.start_type -cnotin 'Automatic','Manual','Disabled','Boot','System') {
    throw 'Service state unavailable.'
  }
} catch {
  '__LABEL__ is not installed on this computer or could not be read. Nothing was changed.'
  exit 1
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
if ($prestate.start_type -cne 'Automatic') {
  '__LABEL__ is not set to start automatically on this computer. Nothing was changed.'
  exit 1
}
if ($prestate.status -ceq 'Running') {
  '__LABEL__ is already running. Nothing was changed.'
  exit 0
}
foreach ($action in 'start','restart') {
  if ($action -ceq 'start') {
    try { Start-Service -Name __SERVICE__ -ErrorAction Stop -WarningAction SilentlyContinue } catch {}
  } else {
    try { Restart-Service -Name __SERVICE__ -ErrorAction Stop -WarningAction SilentlyContinue } catch {}
  }
  for ($seconds = 0; $seconds -le 30; $seconds++) {
    try { $status = [string](Get-Service -Name __SERVICE__ -ErrorAction Stop).Status } catch { $status = 'unknown' }
    if ($status -cnotin 'Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused') { $status = 'unknown' }
    if ($status -ceq 'Running' -or $seconds -eq 30) { break }
    Start-Sleep -Seconds 1
  }
  if ($status -ceq 'Running' -or $status -ceq 'unknown') { break }
}
'__LABEL__: {0}' -f $status
if ($status -ceq 'Running') { exit 0 }
'__LABEL__ did not reach Running.'
exit 1
SERVICE_PS;
    return strtr($template, ["\r\n"=>"\n", '__SERVICE__'=>$name, '__LABEL__'=>$label]);
}

/** The rule instance, including case, selects all three pinned bodies. */
const MP_UPDATE_SERVICES = [
    'wuauserv'=>['label'=>'Windows Update','check'=>'diag_update_service_wuauserv','fix'=>'fix_update_service_wuauserv','undo'=>'undo_update_service_wuauserv'],
    'BITS'=>['label'=>'Background Intelligent Transfer','check'=>'diag_update_service_bits','fix'=>'fix_update_service_bits','undo'=>'undo_update_service_bits'],
];

const MP_EVENTLOG_SERVICES = ['Spooler','Audiosrv','WSearch'];

function mp_catalog_eventlog_body(): string
{
    $body = <<<'EVENTLOG_PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try {
  $names = __SERVICES__
  $product = (Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -OperationTimeoutSec 5).ProductType
  if ($product -notin 1,2,3) { throw 'Unknown computer type' }
  $facts = [ordered]@{log='System';window_minutes=60;errors=0;listed=0;workstation=($product -eq 1)}
  $display = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
  foreach ($name in $names) {
    $service = try { Get-Service -Name $name -ErrorAction Stop } catch {
      if ($_.FullyQualifiedErrorId.Split(',')[0] -cne 'NoServiceFoundForGivenName') { throw }
      $null
    }
    $status = 'Missing'
    $start = 'Missing'
    if ($null -ne $service) {
      $status = [string]$service.Status
      $start = [string]$service.StartType
      if ($service.Name -cne $name -or [string]::IsNullOrEmpty($service.DisplayName) -or
          $status -cnotin 'Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused' -or
          $start -cnotin 'Automatic','Manual','Disabled','Boot','System') { throw 'Unknown service state' }
      $display.Add($service.DisplayName,$name)
    }
    $facts[$name+'_events'] = 0
    $facts[$name+'_status'] = $status
    $facts[$name+'_start_type'] = $start
  }
  $end = Get-Date
  $filter = @{LogName='System';Level=1,2;StartTime=$end.AddMinutes(-60);EndTime=$end}
  $events = @(try { Get-WinEvent -FilterHashtable $filter -MaxEvents 501 -ErrorAction Stop } catch {
    if ($_.FullyQualifiedErrorId.Split(',')[0] -cne 'NoMatchingEventsFound') { throw }
  })
  if ($events.Count -gt 500) { throw 'Event limit exceeded' }
  $facts.errors = $events.Count
  foreach ($record in $events) {
    if ($record.ProviderName -cne 'Service Control Manager' -or $record.Id -notin 7000,7001,7031,7034) { continue }
    $properties = $record.Properties
    if ($properties.Count -eq 0) { continue }
    $first = $properties[0].Value
    if ($first -is [string] -and $display.ContainsKey($first)) {
      $facts[$display[$first]+'_events']++
      $facts.listed++
    }
  }
  'MP-CHECK-V1 {0}' -f ($facts | ConvertTo-Json -Compress -ErrorAction Stop)
} catch {
  'The System event log or service state could not be checked.'
  exit 1
}
exit 0
EVENTLOG_PS;
    return strtr($body, ["\r\n"=>"\n",'__SERVICES__'=>"'".implode("','",MP_EVENTLOG_SERVICES)."'"]);
}

function mp_catalog_update_service_rules(): array
{
    return array_map(static fn(string $name):string=>'svc_running:'.$name,array_keys(MP_UPDATE_SERVICES));
}

function mp_catalog_case_check_bodies(): array
{
    static $bodies=null;
    if ($bodies===null) {
        require_once __DIR__.'/westy_case_verdict.php';
        $catalog=array_column(mp_builtin_script_catalog(),'body','key');
        $bodies=array_intersect_key($catalog,array_flip(array_column(westy_case_verdict_checks(),'check')));
    }
    return $bodies;
}

function mp_catalog_update_service(string $rule, string $body): bool
{
    $name=substr($rule,strlen('svc_running:'));
    return isset(MP_UPDATE_SERVICES[$name]) && $rule==='svc_running:'.$name
        && hash_equals(mp_catalog_update_service_body($name,'fix'),$body);
}

function mp_catalog_first_case_check(string $digest): ?string
{
    require_once __DIR__.'/script_catalog_pins.php';
    foreach (['diag_eventlog_system_services','diag_restart_signal_state'] as $key)
        if (hash_equals(MP_SCRIPT_CATALOG_PINS[$key],$digest)) return $key;
    return null;
}

/** The two repair bodies belong to a case automation. Only its rollback receipt can deliver the matching undo. */
function mp_catalog_update_service_owner_allowed(string $digest,string $owner,?int $sessionId): bool
{
    static $required=null;
    if ($required===null) {
        require_once __DIR__.'/script_catalog_pins.php';
        $required=[];
        foreach (MP_UPDATE_SERVICES as $entry) {
            $required[MP_SCRIPT_CATALOG_PINS[$entry['fix']]]='automation';
            $required[MP_SCRIPT_CATALOG_PINS[$entry['undo']]]='rollback';
        }
    }
    if (mp_catalog_first_case_check($digest)!==null) return ($owner==='operator' && !$sessionId) || ($owner==='westy' && $sessionId>0);
    return !isset($required[$digest]) || ($required[$digest]===$owner && $sessionId>0);
}

function mp_catalog_update_service_body(string $name, string $operation): string
{
    if (!isset(MP_UPDATE_SERVICES[$name]) || !preg_match('/\A[A-Za-z]{1,32}\z/', $name)
        || !in_array($operation, ['check','fix','undo'], true)) throw new InvalidArgumentException('Unknown update service script');
    $read = <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try {
  $service = Get-Service -Name __SERVICE__
  $status = [string]$service.Status
  $startType = [string]$service.StartType
  $product = (Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -OperationTimeoutSec 5).ProductType
  if ($service.Name -cne '__SERVICE__' -or $product -notin 1,2,3 -or
      $status -cnotin 'Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused' -or
      $startType -cnotin 'Automatic','Manual','Disabled','Boot','System') { throw 'Unknown state' }
} catch {
  'The service or workstation state could not be read.'
  exit 1
}
try {
  $joined = (Get-CimInstance -ClassName Win32_ComputerSystem -Property PartOfDomain -OperationTimeoutSec 5).PartOfDomain
  $managed = $joined -isnot [bool] -or $joined
  foreach ($path in 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate','SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU','SOFTWARE\Microsoft\PolicyManager\current\device\Update') {
    if ($managed) { break }
    $registry = Get-WmiObject -Namespace root/default -List -Class StdRegProv -ErrorAction Stop
    $options = [System.Management.InvokeMethodOptions]::new()
    $architecture = if ([Environment]::Is64BitOperatingSystem) { 64 } else { 32 }
    $options.Context.Add('__ProviderArchitecture',$architecture)
    $options.Context.Add('__RequiredArchitecture',$true)
    $options.Timeout = [TimeSpan]::FromSeconds(5)
    $arguments = $registry.GetMethodParameters('EnumValues')
    $arguments.hDefKey = [uint32]2147483650
    $arguments.sSubKeyName = $path
    $result = $registry.InvokeMethod('EnumValues',$arguments,$options)
    $managed = $result.ReturnValue -isnot [uint32] -or $result.ReturnValue -notin 0,2,3 -or
      ($result.ReturnValue -eq 0 -and ($null -eq $result.PSObject.Properties['sNames'] -or $result.sNames.Count -gt 0))
  }
} catch { $managed = $true }
$prestate = [ordered]@{name='__SERVICE__';status=$status;start_type=$startType;workstation=($product -eq 1);policy_managed=[bool]$managed}
PS;
    $fix = <<<'PS'
$reason = if (!$prestate.workstation) { 'not_workstation' }
  elseif ($startType -ceq 'Disabled') { if ($managed) { 'policy_managed' } else { 'disabled' } }
  elseif ($startType -cin 'Automatic','Manual' -and $status -cin 'Running','Stopped') { 'healthy' }
  else { 'unsupported_state' }
$prestate.action = if ($reason -ceq 'disabled') { 'restore_start_type' } else { 'none' }
$prestate.reason = $reason
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
if ($prestate.action -ceq 'none') { 'The service does not qualify for this repair. Nothing was changed.'; exit 1 }
$startedHere = $false
$interfaceTimedOut = $false
try {
  Set-Service -Name __SERVICE__ -StartupType Manual
  try {
    $service.Start()
    $startedHere = $status -ceq 'Stopped'
  } catch {
    $failure = $_.Exception.GetBaseException()
    if ($failure -isnot [ComponentModel.Win32Exception] -or $failure.NativeErrorCode -ne 1056) { throw }
  }
  for ($second = 0; $second -le 30; $second++) {
    if ((Get-Service -Name __SERVICE__).Status -eq 'Running') { break }
    if ($second -eq 30) { throw 'Start timed out' }
    Start-Sleep -Seconds 1
  }
  $query = {
    $ErrorActionPreference = 'Stop'
    __INTERFACE__
    $true
  }
  $runner = [PowerShell]::Create()
  $async = $null
  try {
    $null = $runner.AddScript($query.ToString())
    $async = $runner.BeginInvoke()
    if (!$async.AsyncWaitHandle.WaitOne(30000)) {
      $interfaceTimedOut = $true
      throw 'Interface timed out'
    }
    $answer = $runner.EndInvoke($async)
    if ($runner.HadErrors -or $answer.Count -ne 1 -or $answer[0] -isnot [bool] -or !$answer[0]) { throw 'Interface unavailable' }
  } finally {
    if (!$interfaceTimedOut) { $runner.Dispose() }
  }
  'The service reached Running and its local interface answered.'
  exit 0
} catch {
  if ($startedHere) {
    try { if ((Get-Service -Name __SERVICE__).Status -ne 'Stopped') { Stop-Service -Name __SERVICE__ -ErrorAction Stop } }
    catch { 'The service stop could not be confirmed.' }
  }
  try {
    Set-Service -Name __SERVICE__ -StartupType Disabled
    'The repair failed. The startup setting was restored to Disabled.'
  } catch { 'The repair failed and restoring Disabled could not be confirmed.' }
  if ($interfaceTimedOut) {
    # Ordinary PowerShell shutdown waits for a blocked COM/native call in the other runspace.
    [Console]::Out.Flush()
    [Console]::Error.Flush()
    [Environment]::Exit(1)
  }
  exit 1
}
PS;
    // The undo has only its baked service name. It also stops a service that was running before the fix.
    $undo = <<<'PS'
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
try {
  $service = Get-Service -Name __SERVICE__
  if ($service.Name -cne '__SERVICE__') { throw 'Unknown service' }
  if ($service.Status -eq 'Running') { Stop-Service -Name __SERVICE__ }
  Set-Service -Name __SERVICE__ -StartupType Disabled
  'The startup setting was restored to Disabled.'
  exit 0
} catch { 'The service rollback could not be confirmed.'; exit 1 }
PS;
    $check = <<<'PS'
'MP-CHECK-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
exit 0
PS;
    $bits = <<<'PS'
$null = Get-BitsTransfer -AllUsers -ErrorAction Stop
PS;
    $update = <<<'PS'
$count = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().GetTotalHistoryCount()
  if ($null -eq $count -or $count -lt 0) { throw 'History unavailable' }
PS;
    $body = match ($operation) {
        'check'=>$read."\n".$check, 'fix'=>$read."\n".$fix, 'undo'=>$undo,
    };
    return strtr(str_replace("\r\n","\n",$body), ['__SERVICE__'=>$name,
        '__INTERFACE__'=>str_replace("\r\n","\n",$name==='BITS'?$bits:$update)]);
}

/** The complete list of non-system drive letters whose old Recycle Bin items Westy may remove. */
const MP_DATA_DRIVE_LETTERS = ['D','E','F','G','H'];

/** The drive letter for a `maint_recycle_cleanup_<letter>` catalog key, or null for any other key. */
function mp_catalog_data_drive_letter(string $key): ?string
{
    foreach (MP_DATA_DRIVE_LETTERS as $letter) {
        if ($key === 'maint_recycle_cleanup_'.strtolower($letter)) return $letter;
    }
    return null;
}

/** Exact alert and body for observation of a completed data-drive cleanup. */
function mp_catalog_data_drive_cleanup(string $rule, string $body): bool
{
    foreach (MP_DATA_DRIVE_LETTERS as $letter) {
        if ($rule === "disk_pct:$letter:" || $rule === "disk_free_gb:$letter:") {
            return hash_equals(mp_catalog_data_drive_cleanup_body($letter), $body);
        }
    }
    return false;
}

/** The one reviewed cleanup script for a listed drive letter. Throws for any other letter. */
function mp_catalog_data_drive_cleanup_body(string $letter): string
{
    if (!in_array($letter, MP_DATA_DRIVE_LETTERS, true)) throw new InvalidArgumentException('Unlisted cleanup drive.');
    $template = <<<'DATA_DRIVE_PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$timer = [Diagnostics.Stopwatch]::StartNew()
$started = (Get-Date).ToUniversalTime()
$cutoff = $started.AddHours(-720).ToFileTimeUtc()
$drive = '__DRIVE__:'
$root = '__DRIVE__:\$RECYCLE.BIN'
$binName = [IO.Path]::GetFileName($root)

function Read-Disk {
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='__DRIVE__:'" -OperationTimeoutSec 8 -ErrorAction Stop
    if ($null -eq $disk -or $disk.DeviceID -ne $drive -or $disk.DriveType -ne 3 -or $disk.FileSystem -ne 'NTFS' -or
        $null -eq $disk.FreeSpace -or $null -eq $disk.Size -or $disk.FreeSpace -lt 0 -or
        $disk.FreeSpace -gt $disk.Size -or $disk.Size -gt 9007199254740992L) { throw 'Invalid drive reading.' }
    $disk
}

# Below the drive root, NTFS opens each single name relative to its parent handle and opens
# reparse points themselves. Only the candidate metadata and removal targets deny write/delete sharing.
# Bind these file and volume APIs in memory. Windows PowerShell's Add-Type compiler writes temp files.
function Get-FileApi {
    $assemblyName = [Reflection.AssemblyName]::new('RecycleFileApi')
    $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly($assemblyName,'Run')
    $module = $assembly.DefineDynamicModule('Files')
    $type = $module.DefineType('RecycleFiles','Public,Abstract,Sealed')
    $ptr = [IntPtr]
    $handleType = [Microsoft.Win32.SafeHandles.SafeFileHandle]
    $io = [IntPtr[]]
    $calls = [ordered]@{
        NtOpenFile = @($ptr.MakeByRefType(),[uint32],$io,$io,[uint32],[uint32])
        NtQueryInformationFile = @($handleType,$io,[byte[]],[uint32],[int])
        NtQueryVolumeInformationFile = @($handleType,$io,[byte[]],[uint32],[int])
        NtQueryDirectoryFile = @($handleType,$ptr,$ptr,$ptr,$io,[byte[]],[uint32],[int],[byte],$ptr,[byte])
        NtReadFile = @($handleType,$ptr,$ptr,$ptr,$io,[byte[]],[uint32],$ptr,$ptr)
        NtSetInformationFile = @($handleType,$io,[byte[]],[uint32],[int])
    }
    foreach ($name in $calls.Keys) {
        $method = $type.DefinePInvokeMethod($name,'ntdll.dll','Public,Static,PinvokeImpl','Standard',[int],[type[]]$calls[$name],'Winapi','None')
        $method.SetImplementationFlags('PreserveSig')
    }
    $type.CreateType()
}
function Open-Entry($parent,[string]$name,[int]$access,[switch]$AllowMissing,[switch]$SharedFolder) {
    $word = [IntPtr]::Size
    $attributes = [IntPtr[]]::new(6) # OBJECT_ATTRIBUTES, pointer-aligned on both architectures.
    $attributes[0] = [IntPtr](6*$word)
    if ($null -ne $parent) {
        if (!$name -or $name -in '.','..' -or $name.IndexOfAny([char[]]'\/:') -ge 0 -or $name.Contains([char]0)) { throw 'Invalid child name.' }
        $attributes[1] = $parent.DangerousGetHandle()
        if ($parent -eq $driveHandle) {
            if ($name -cne $binName) { throw 'Invalid Recycle Bin name.' }
            $attributes[3] = [IntPtr]64 # Only the fixed Recycle Bin name is opened case-insensitively.
        }
    } elseif ($name -ceq ('\DosDevices\'+$drive+'\')) {
        $attributes[3] = [IntPtr]64
    } else { throw 'Invalid root.' }
    $chars = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($name)
    $unicode = [Runtime.InteropServices.Marshal]::AllocHGlobal(2*$word)
    try {
        [Runtime.InteropServices.Marshal]::WriteInt16($unicode,0,[int16]($name.Length*2))
        [Runtime.InteropServices.Marshal]::WriteInt16($unicode,2,[int16]($name.Length*2+2))
        [Runtime.InteropServices.Marshal]::WriteIntPtr($unicode,$word,$chars)
        $attributes[2] = $unicode
        $raw = [IntPtr]::Zero
        # Give readers of the bin and SID directories normal read/write/delete sharing.
        $sharing = if ($SharedFolder) { 7 } else { 1 }
        $status = $api::NtOpenFile([ref]$raw,(0x100080 -bor $access),$attributes,$ioStatus,$sharing,0x204020)
        if ($AllowMissing -and $status -in -1073741772,-1073741809) { return $null }
        if ($status -ne 0) { throw 'Entry could not be opened.' }
        [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($raw,$true)
    } finally {
        [Runtime.InteropServices.Marshal]::FreeHGlobal($unicode)
        [Runtime.InteropServices.Marshal]::FreeHGlobal($chars)
    }
}
function Read-Info($handle,[int]$kind,[int]$length) {
    $buffer = [byte[]]::new($length)
    if ($api::NtQueryInformationFile($handle,$ioStatus,$buffer,$length,$kind) -ne 0) { throw 'Entry could not be checked.' }
    return ,$buffer
}
function Test-Directory($handle) {
    $basic = Read-Info $handle 4 40
    ([BitConverter]::ToInt32($basic,32) -band 1040) -eq 16
}
function Test-Identity($handle,[long]$id) {
    [BitConverter]::ToInt64((Read-Info $handle 6 8),0) -eq $id
}
function Confirm-PairParent($sid) {
    # The opened $I denies delete sharing. NTFS prevents moving its ancestors while it is open.
    # Reopen both names from the drive root because a shared parent could have moved before the $I open.
    $currentBin = Open-Entry $driveHandle $binName 1 -SharedFolder
    try {
        if (!(Test-Directory $currentBin) -or !(Test-Identity $currentBin $binId)) { throw 'Recycle Bin changed.' }
        $currentSid = Open-Entry $currentBin $sid.Name 1 -SharedFolder
        try {
            if (!(Test-Directory $currentSid) -or !(Test-Identity $currentSid $sid.Id)) { throw 'User folder changed.' }
        } finally { $currentSid.Dispose() }
    } finally { $currentBin.Dispose() }
}
function Read-Children($directory) {
    # FILE_ID_BOTH_DIR_INFORMATION supplies actual names (including locked files) and NTFS file IDs.
    $buffer = [byte[]]::new(32768)
    $first = 1
    while ($true) {
        if ($timer.Elapsed.TotalSeconds -ge 240) { throw 'Time limit.' }
        $status = $api::NtQueryDirectoryFile($directory,$zero,$zero,$zero,$ioStatus,$buffer,$buffer.Length,37,0,$zero,$first)
        if ($status -eq -2147483642) { break } # STATUS_NO_MORE_FILES
        if ($status -ne 0) { throw 'Directory could not be checked.' }
        $first = 0
        $at = 0
        do {
            $next = [BitConverter]::ToInt32($buffer,$at)
            $length = [BitConverter]::ToInt32($buffer,$at+60)
            $name = [Text.Encoding]::Unicode.GetString($buffer,$at+104,$length)
            if ($name -cnotin '.','..') {
                [pscustomobject]@{Name=$name; Id=[BitConverter]::ToInt64($buffer,$at+96); Attributes=[BitConverter]::ToInt32($buffer,$at+56)}
            }
            $at += $next
        } while ($next -gt 0)
    }
}
function Read-Header($handle) {
    $basic = Read-Info $handle 4 40
    $standard = Read-Info $handle 5 24
    $written = [BitConverter]::ToInt64($basic,16)
    $length = [BitConverter]::ToInt64($standard,8)
    if (([BitConverter]::ToInt32($basic,32) -band 1040) -or $written -ge $cutoff -or $length -lt 24 -or $length -gt 1048 -or
        [BitConverter]::ToInt32($standard,16) -ne 1) { return }
    $header = [byte[]]::new(24)
    if ($api::NtReadFile($handle,$zero,$zero,$zero,$ioStatus,$header,24,$zero,$zero) -ne 0 -or $ioStatus[1].ToInt64() -ne 24) { return }
    $version = [BitConverter]::ToInt64($header,0)
    $size = [BitConverter]::ToInt64($header,8)
    $deleted = [BitConverter]::ToInt64($header,16)
    if ($version -notin 1,2 -or $size -lt 0 -or $deleted -lt 0 -or $deleted -ge $cutoff) { return }
    [pscustomobject]@{Size=$size; Deleted=$deleted; Written=$written; Version=$version}
}
function Find-Pairs($binHandle) {
    foreach ($sid in (Read-Children $binHandle)) {
        if (($sid.Attributes -band 1040) -ne 16 -or $sid.Name -cnotmatch '\AS-1-(?:5-21|12-1)(?:-[0-9]{1,10}){4}\z') { continue }
        try {
            if ([Security.Principal.SecurityIdentifier]::new($sid.Name).Value -cne $sid.Name) { continue }
        } catch { continue }
        try { $folder = Open-Entry $binHandle $sid.Name 1 -SharedFolder } catch { continue }
        try {
            if (!(Test-Directory $folder) -or !(Test-Identity $folder $sid.Id)) { continue }
            $entries = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            foreach ($entry in (Read-Children $folder)) { $entries[$entry.Name] = $entry }
            foreach ($entry in $entries.Values) {
                if ($timer.Elapsed.TotalSeconds -ge 240) { throw 'Time limit.' }
                if (($entry.Attributes -band 1040) -or !$entry.Name.StartsWith('$I',[StringComparison]::Ordinal) -or $entry.Name.Length -le 2) { continue }
                $dataName = '$R'+$entry.Name.Substring(2)
                if (!$entries.ContainsKey($dataName)) { continue }
                try {
                    $info = Open-Entry $folder $entry.Name 1
                    try {
                        if (!(Test-Identity $info $entry.Id)) { continue }
                        Confirm-PairParent $sid
                        $header = Read-Header $info
                    } finally { $info.Dispose() }
                } catch { continue }
                if ($null -ne $header) {
                    [pscustomobject]@{Sid=$sid; Info=$entry; Data=$entries[$dataName]; Header=$header}
                }
            }
        } finally { $folder.Dispose() }
    }
}
$driveHandle = $null
$binHandle = $null
try {
    if (!$env:SystemDrive -or $env:SystemDrive -eq $drive) { throw 'System drive.' }
    $disk = Read-Disk
    $product = (Get-CimInstance Win32_OperatingSystem -Property ProductType -OperationTimeoutSec 8 -ErrorAction Stop).ProductType
    if ($product -notin 1,2,3) { throw 'Unknown computer type.' }
    $api = Get-FileApi
    $zero = [IntPtr]::Zero
    $ioStatus = [IntPtr[]]::new(2)
    $driveHandle = Open-Entry $null ('\DosDevices\'+$drive+'\') 0 -SharedFolder
    if (!(Test-Directory $driveHandle)) { throw 'Invalid drive root.' }
    $binHandle = Open-Entry $driveHandle $binName 1 -SharedFolder
    if (!(Test-Directory $binHandle)) { throw 'Invalid Recycle Bin.' }
    $binId = [BitConverter]::ToInt64((Read-Info $binHandle 6 8),0)
    $pairs = @(Find-Pairs $binHandle)
    $bytes = 0L
    foreach ($pair in $pairs) {
        if ($pair.Header.Size -gt 9007199254740992L - $bytes) { throw 'Unrepresentable total.' }
        $bytes += $pair.Header.Size
    }
    $prestate = [ordered]@{drive=$drive; free_bytes=[long]$disk.FreeSpace; size_bytes=[long]$disk.Size
        candidate_items=$pairs.Count; candidate_bytes=$bytes; workstation=($product -eq 1)}
} catch {
    if ($null -ne $binHandle) { $binHandle.Dispose() }
    if ($null -ne $driveHandle) { $driveHandle.Dispose() }
    'The drive or its Recycle Bin could not be checked. Nothing was changed.'
    exit 1
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)

function Test-Deadline {
    $timer.Elapsed.TotalSeconds -ge 210 -or (Get-Date).ToUniversalTime() -ge $started.AddSeconds(210)
}
function Read-VolumeFree($handle) {
    # FILE_FS_FULL_SIZE_INFORMATION reports actual free allocation units on this open volume.
    $buffer = [byte[]]::new(32)
    if ($api::NtQueryVolumeInformationFile($handle,$ioStatus,$buffer,32,7) -ne 0) { throw 'Volume could not be measured.' }
    [BitConverter]::ToInt64($buffer,16) * [long][BitConverter]::ToUInt32($buffer,24) * [BitConverter]::ToUInt32($buffer,28)
}
function Remove-OpenedEntry($handle) {
    # Standard disposition marks the opened name for deletion when the handle closes.
    if ($api::NtSetInformationFile($handle,$ioStatus,[byte[]]@(1),1,13) -eq 0) { return }
    # Newer NTFS can unlink a read-only name without clearing attributes on its other hard links.
    if (!([BitConverter]::ToInt32((Read-Info $handle 4 40),32) -band 1)) { throw 'Entry could not be removed.' }
    $flags = [BitConverter]::GetBytes([int]0x13)
    if ($api::NtSetInformationFile($handle,$ioStatus,$flags,4,64) -ne 0) { throw 'Entry could not be removed.' }
}
function Remove-DataEntry($parent,$entry) {
    if (Test-Deadline) { throw 'Time limit.' }
    $handle = Open-Entry $parent $entry.Name 0x10001 # DELETE and list directory
    try {
        if (!(Test-Identity $handle $entry.Id)) { throw 'Entry changed.' }
        if (Test-Directory $handle) {
            foreach ($child in (Read-Children $handle)) { Remove-DataEntry $handle $child }
        }
        Remove-OpenedEntry $handle
    } finally { $handle.Dispose() }
}
try {
    if (!$prestate.workstation) { 'This computer is a server. Nothing was changed.'; exit 1 }
    if ($bytes -lt 1GB) { 'Recycle Bin items older than 30 days on drive __DRIVE__: total less than 1 GB. Nothing was changed.'; exit 1 }
    $removed = 0
    $freeAfter = $null
    foreach ($pair in $pairs) {
        if (Test-Deadline) { break }
        try {
            $folder = Open-Entry $binHandle $pair.Sid.Name 1 -SharedFolder
            try {
                if (!(Test-Directory $folder) -or !(Test-Identity $folder $pair.Sid.Id)) { continue }
                $info = Open-Entry $folder $pair.Info.Name 0x10001
                try {
                    if (!(Test-Identity $info $pair.Info.Id)) { continue }
                    Confirm-PairParent $pair.Sid
                    $current = Read-Header $info
                    if ($null -eq $current -or $current.Size -ne $pair.Header.Size -or $current.Deleted -ne $pair.Header.Deleted -or
                        $current.Written -ne $pair.Header.Written -or $current.Version -ne $pair.Header.Version) { continue }
                    Remove-DataEntry $folder $pair.Data
                    $remaining = Open-Entry $folder $pair.Data.Name 0 -AllowMissing
                    if ($null -ne $remaining) { $remaining.Dispose(); continue }
                    # Keep a real post-removal reading even if the final disk query becomes unavailable.
                    try { $freeAfter = Read-VolumeFree $binHandle } catch {
                        if ($null -eq $freeAfter) { $freeAfter = [IO.DriveInfo]::new($drive).TotalFreeSpace }
                    }
                    Remove-OpenedEntry $info
                } finally { $info.Dispose() }
                $remaining = Open-Entry $folder $pair.Info.Name 0 -AllowMissing
                if ($null -eq $remaining) { $removed++ } else { $remaining.Dispose() }
            } finally { $folder.Dispose() }
        } catch { continue }
    }
    if ($removed) {
        try { $freeAfter = [long](Read-Disk).FreeSpace } catch {
            try { $freeAfter = Read-VolumeFree $binHandle } catch { } # Keep the last measured value.
        }
    }
} finally { $binHandle.Dispose(); $driveHandle.Dispose() }
if (!$removed) { 'No Recycle Bin item on drive __DRIVE__: could be removed.'; exit 1 }
'Old Recycle Bin items removed from drive __DRIVE__:.'
'Items removed: {0}' -f $removed
'Items skipped (in use, locked or out of time): {0}' -f ($pairs.Count-$removed)
$mb = [Math]::Max(0L,$freeAfter-$prestate.free_bytes)/1MB
'Space reclaimed: {0} MB' -f $mb.ToString('F1',[Globalization.CultureInfo]::InvariantCulture)
exit 0
DATA_DRIVE_PS;
    return strtr($template, ["\r\n"=>"\n", '__DRIVE__'=>$letter]);
}

/**
 * The built-in catalog. Each entry: key (stable identifier), category, name (unique, ≤160, prefixed),
 * language ('powershell'|'cmd'), risk_level ('low'|'medium'|'high' — declared honestly; the 4A.5 safety
 * audit independently re-derives signals from the body and deliberately over-flags), description (≤500),
 * body. PURE — no I/O, no config, no database.
 */
// Review each body edit together with its SHA-256 in script_catalog_pins.php.
function mp_builtin_script_catalog(): array
{
    // Both reviewed scripts read the same two machine-wide indicators and the same boot clock.
    $restartReadings = <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$pending = foreach ($path in @(
  'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
  'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)) {
  $result = Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName EnumKey -Arguments @{hDefKey=[uint32]2147483650; sSubKeyName=$path} -ErrorAction Stop
  if ($result.ReturnValue -isnot [uint32] -or $result.ReturnValue -notin 0,2,3) { throw 'Restart indicators could not be read.' }
  $result.ReturnValue -eq 0
}
$boot = (Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop).LastBootUpTime
if ($boot -isnot [datetime]) { throw 'Last boot time could not be read.' }
$age = ([datetime]::UtcNow - $boot.ToUniversalTime()).TotalDays
if ($age -lt 0) { throw 'Last boot time is in the future.' }
$days = [int][Math]::Min(9999, [Math]::Floor($age))
PS;
    // The scheduled check and the fix measure the same files and use the same integer boundaries.
    $cleanupReadings = <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cutoff = (Get-Date).AddHours(-24)
$root = 'C:\Windows\Temp'
foreach ($parent in @('C:\', 'C:\Windows', $root)) {
  $item = Get-Item -LiteralPath $parent -Force
  if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'System temp location is not an ordinary directory.'
  }
}
$disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop
if ($null -eq $disk.FreeSpace -or $null -eq $disk.Size -or $disk.FreeSpace -lt 0 -or $disk.FreeSpace -gt $disk.Size -or $disk.Size -gt 9007199254740992L) {
  throw 'System drive space is unavailable.'
}
[int64]$free = $disk.FreeSpace
[int64]$size = $disk.Size
[int64]$candidateBytes = 0
Get-ChildItem -LiteralPath $root -Force -File | Where-Object {
  $_.LastWriteTime -lt $cutoff -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
} | ForEach-Object {
  if ($null -eq $_.Length -or $_.Length -lt 0) { throw 'System temp file length is unavailable.' }
  $candidateBytes += [int64]$_.Length
}
if ($candidateBytes -gt 9007199254740992L) { throw 'System temp totals exceed the supported range.' }
$afterTemp = [Math]::Min($size, $free + $candidateBytes)
$lowNow = $free -lt 5368709120L -or ($size - $free) * 100L -gt $size * 95L
$lowAfterTemp = $afterTemp -lt 5368709120L -or ($size - $afterTemp) * 100L -gt $size * 95L
$due = $lowNow -and $lowAfterTemp
PS;
    $serviceRepairs = [];
    foreach (MP_RESTART_SERVICES as $name=>$service) {
        $label=$service['label'];
        $serviceRepairs[]=[
            'key'=>$service['catalog_key'], 'category'=>'remediation', 'name'=>'Repair — Start '.$label,
            'language'=>'powershell', 'risk_level'=>'medium',
            'description'=>"Starts $label if it has stopped and is set to start automatically. Restarts it only if it does not come up. Never changes its startup setting and never stops another service. Changes nothing if the service is missing or is not set to Automatic.",
            'self_heal'=>[
                'triggers'=>[['rule_key'=>'svc_running:'.$name, 'metric_key'=>'svc_running', 'instance'=>$name]],
                'cooldown_min'=>60, 'max_per_day'=>3, 'verification_timeout_min'=>15,
                'circuit_failure_limit'=>3, 'circuit_window_min'=>360, 'tenant_hourly_cap'=>10, 'eligible_seen_within_min'=>5,
            ],
            'body'=>mp_catalog_service_restart_body($name,$label),
        ];
    }
    $updateScripts = [];
    foreach (MP_UPDATE_SERVICES as $name=>$service) {
        $label = $service['label'];
        foreach (['check','fix','undo'] as $operation) {
            [$category,$title,$risk,$description] = match ($operation) {
                'check'=>['diagnostics','Diagnostics — Check '.$label,'low','Reads the service state, workstation type and presence of update management policy.'],
                'fix'=>['remediation','Repair — Restore '.$label,'medium','Restores a disabled service to Manual on an unmanaged workstation and checks its local interface.'],
                'undo'=>['remediation','Repair — Undo '.$label.' startup repair','medium','Stops the service if running and restores the original Disabled startup setting.'],
            };
            $entry = ['key'=>$service[$operation],'category'=>$category,'name'=>$title,'language'=>'powershell',
                'risk_level'=>$risk,'description'=>$description,'body'=>mp_catalog_update_service_body($name,$operation)];
            if ($operation === 'fix') $entry['self_heal'] = [
                'triggers'=>[['rule_key'=>'svc_running:'.$name,'metric_key'=>'svc_running','instance'=>$name]],
                'cooldown_min'=>60,'max_per_day'=>3,'verification_timeout_min'=>15,'circuit_failure_limit'=>3,
                'circuit_window_min'=>360,'tenant_hourly_cap'=>10,'eligible_seen_within_min'=>5,
            ];
            $updateScripts[] = $entry;
        }
    }
    $driveRepairs = [];
    foreach (MP_DATA_DRIVE_LETTERS as $letter) {
        $driveRepairs[] = [
            'key'=>'maint_recycle_cleanup_'.strtolower($letter), 'category'=>'maintenance',
            'name'=>"Maintenance — Clear old Recycle Bin items on drive $letter:",
            'language'=>'powershell', 'risk_level'=>'medium',
            'description'=>"Permanently removes Recycle Bin items older than 30 days on drive $letter: when they total at least 1 GB. Runs only on a workstation with a fixed NTFS data drive. Never follows links.",
            'self_heal'=>[
                'triggers'=>[['rule_key'=>"disk_pct:$letter:", 'metric_key'=>'disk_pct', 'instance'=>"$letter:"],
                    ['rule_key'=>"disk_free_gb:$letter:", 'metric_key'=>'disk_free_gb', 'instance'=>"$letter:"]],
                'cooldown_min'=>1440, 'max_per_day'=>1, 'verification_timeout_min'=>15,
                'circuit_failure_limit'=>2, 'circuit_window_min'=>1440, 'tenant_hourly_cap'=>10, 'eligible_seen_within_min'=>5,
            ],
            'body'=>mp_catalog_data_drive_cleanup_body($letter),
        ];
    }
    $catalog = [

        /* ══ Maintenance & cleanup ══════════════════════════════════════════════════════════════ */

        [
            'key' => 'maint_clear_temp', 'category' => 'maintenance',
            'name' => 'Maintenance — Clear temp files',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Deletes files older than seven days from Windows Temp and signed-out workstation users\' Temp, keeping whole folders if anything inside is recent or in use.',
            'self_heal' => [
                'triggers' => [
                    ['rule_key' => 'disk_pct:C:', 'metric_key' => 'disk_pct', 'instance' => 'C:'],
                    ['rule_key' => 'disk_free_gb:C:', 'metric_key' => 'disk_free_gb', 'instance' => 'C:'],
                ],
                'cooldown_min' => 360, 'max_per_day' => 2,
                'verification_timeout_min' => 15,
                'circuit_failure_limit' => 2, 'circuit_window_min' => 1440,
                'tenant_hourly_cap' => 10, 'eligible_seen_within_min' => 5,
            ],
            'body' => <<<'PS'
$SystemRoot = 'C:\Windows'
$WindowsTemp = 'C:\Windows\Temp'
$UsersRoot = 'C:\Users'
$ProfileTempTail = 'AppData\Local\Temp'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$clock = [Diagnostics.Stopwatch]::StartNew()

function Get-FileApi {
    if ('MilepostTemp.Nt' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MilepostTemp {
    public sealed class Entry {
        public string Name, Parent;
        public long Id, Created, Written, Changed, Size;
        public int Attributes;
        public bool Directory { get { return (Attributes & 16) != 0; } }
        public bool Skip { get { return (Attributes & (0x400 | 0x1000 | 0x40000 | 0x400000 | 0x40)) != 0; } }
        public bool Same(Entry e) {
            // NTFS can list a directory with size zero while its own handle reports the index size.
            return e != null && Id == e.Id && Created == e.Created && Written == e.Written &&
                Changed == e.Changed && Attributes == e.Attributes && (Directory || Size == e.Size);
        }
    }
    public sealed class Budget {
        public readonly Stopwatch Clock;
        readonly int deadlineSeconds;
        public Budget(Stopwatch clock, int deadlineSeconds) { Clock=clock; this.deadlineSeconds=deadlineSeconds; }
        public bool Exhausted { get { return Clock.Elapsed.TotalSeconds >= deadlineSeconds || Scanned >= 200000; } }
        public readonly long Cutoff = DateTime.UtcNow.AddDays(-7).ToFileTimeUtc();
        public int Scanned;
        public void Check() {
            if (Exhausted) throw new InvalidOperationException("Scan limit.");
        }
    }
    // PowerShell 5.1 needs public cursor methods. Disposing early frees the active native listing buffer.
    public sealed class Cursor : IDisposable {
        readonly IEnumerator<Entry> entries;
        public Cursor(SafeFileHandle directory, Budget limit) { entries=Nt.Children(directory,limit,null).GetEnumerator(); }
        public Entry Current { get { return entries.Current; } }
        public bool MoveNext() { return entries.MoveNext(); }
        public void Dispose() { entries.Dispose(); }
    }
    public static class Nt {
        [StructLayout(LayoutKind.Sequential)]
        struct UnicodeName { public ushort Length, Maximum; public IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)]
        struct ObjectAttributes { public int Length; public IntPtr Root, Name; public uint Flags; public IntPtr Security, Quality; }
        [StructLayout(LayoutKind.Sequential)]
        struct IoStatus { public IntPtr Status, Information; }
        [DllImport("ntdll.dll")]
        static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attr, out IoStatus io,
            IntPtr allocation, uint fileAttributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
        [DllImport("ntdll.dll")]
        static extern int NtQueryDirectoryFile(SafeFileHandle handle, IntPtr ev, IntPtr apc, IntPtr context,
            out IoStatus io, IntPtr data, int length, int kind, byte single, IntPtr name, byte restart);
        [DllImport("ntdll.dll")]
        static extern int NtQueryInformationFile(SafeFileHandle handle, out IoStatus io, [Out] byte[] data, int length, int kind);
        [DllImport("ntdll.dll")]
        static extern int NtSetInformationFile(SafeFileHandle handle, out IoStatus io, byte[] data, int length, int kind);

        sealed class Name : IDisposable {
            readonly IntPtr chars;
            public readonly IntPtr Pointer;
            public Name(string value) {
                ushort length = checked((ushort)(value.Length * 2));
                chars = Marshal.StringToHGlobalUni(value);
                Pointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeName)));
                Marshal.StructureToPtr(new UnicodeName { Length=length, Maximum=length, Buffer=chars }, Pointer, false);
            }
            public void Dispose() { Marshal.FreeHGlobal(Pointer); Marshal.FreeHGlobal(chars); }
        }
        static bool Missing(int status) { return status == unchecked((int)0xc0000034) || status == unchecked((int)0xc000000f); }
        // Only the drive root is absolute. Every other open is a single case-exact entry on its parent handle.
        public static SafeFileHandle Open(SafeFileHandle parent, string name, int access, int share, bool directory, bool missingOK) {
            if (parent == null ? !System.Text.RegularExpressions.Regex.IsMatch(name, @"^\\DosDevices\\[A-Za-z]:\\\z") :
                String.IsNullOrEmpty(name) || name == "." || name == ".." || name.IndexOfAny(new char[]{'\\','/',':','\0'}) >= 0)
                throw new ArgumentException("Invalid name.");
            using (Name n = new Name(name)) {
                var attr = new ObjectAttributes { Length=Marshal.SizeOf(typeof(ObjectAttributes)), Name=n.Pointer,
                    Root=parent == null ? IntPtr.Zero : parent.DangerousGetHandle() };
                IoStatus io; SafeFileHandle h;
                // SYNCHRONIZE, READ_ATTRIBUTES; OPEN only; OPEN_REPARSE_POINT, SYNCHRONOUS_IO_NONALERT.
                int status = NtCreateFile(out h, (uint)(0x100080 | access), ref attr, out io, IntPtr.Zero, 0, (uint)share,
                    1, (uint)(0x200020 | (directory ? 1 : 0x40)), IntPtr.Zero, 0);
                GC.KeepAlive(parent);
                if (status == 0) return h;
                if (h != null) h.Dispose();
                if (missingOK && Missing(status)) return null;
                throw new InvalidOperationException("Open refused.");
            }
        }
        static byte[] Info(SafeFileHandle h, int kind, int length) {
            IoStatus io; byte[] data = new byte[length];
            if (NtQueryInformationFile(h, out io, data, length, kind) != 0) throw new InvalidOperationException("Metadata unavailable.");
            return data;
        }
        public static Entry Stat(SafeFileHandle h) {
            byte[] basic = Info(h, 4, 40), size = Info(h, 5, 24);
            return new Entry { Id=BitConverter.ToInt64(Info(h, 6, 8),0), Created=BitConverter.ToInt64(basic,0),
                Written=BitConverter.ToInt64(basic,16), Changed=BitConverter.ToInt64(basic,24),
                Size=BitConverter.ToInt64(size,8), Attributes=BitConverter.ToInt32(basic,32) };
        }
        // FILE_ID_BOTH_DIR_INFORMATION contains all measurement data, including metadata for held files.
        // A name filter is used only on a freshly opened directory handle.
        public static IEnumerable<Entry> Children(SafeFileHandle dir, Budget limit, string only) {
            const int length = 65536;
            IntPtr buf = Marshal.AllocHGlobal(length);
            using (Name filter = String.IsNullOrEmpty(only) ? null : new Name(only)) {
                try {
                    byte first = 1;
                    while (true) {
                        limit.Check(); IoStatus io;
                        int status = NtQueryDirectoryFile(dir, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out io, buf, length,
                            37, 0, filter == null ? IntPtr.Zero : filter.Pointer, first);
                        if (status == unchecked((int)0x80000006) || (filter != null && Missing(status))) break;
                        if (status != 0) throw new InvalidOperationException("Listing unavailable.");
                        first = 0;
                        int used = checked((int)io.Information.ToInt64());
                        for (int offset=0; ;) {
                            if (offset < 0 || offset+104 > used || used > length) throw new InvalidOperationException("Invalid listing.");
                            IntPtr row = IntPtr.Add(buf,offset);
                            int bytes = Marshal.ReadInt32(row,60), next = Marshal.ReadInt32(row);
                            if (bytes <= 0 || (bytes & 1) != 0 || bytes > used-offset-104) throw new InvalidOperationException("Invalid name.");
                            string name = Marshal.PtrToStringUni(IntPtr.Add(row,104),bytes/2);
                            if (name != "." && name != "..") {
                                limit.Check(); limit.Scanned++;
                                if (filter == null || name == only) yield return new Entry { Name=name,
                                    Id=Marshal.ReadInt64(row,96), Created=Marshal.ReadInt64(row,8), Written=Marshal.ReadInt64(row,24),
                                    Changed=Marshal.ReadInt64(row,32), Size=Marshal.ReadInt64(row,40), Attributes=Marshal.ReadInt32(row,56) };
                            }
                            if (next == 0) break;
                            if (next < 104+bytes || next > used-offset) throw new InvalidOperationException("Invalid offset.");
                            offset += next;
                        }
                    }
                } finally { Marshal.FreeHGlobal(buf); }
            }
        }
        public static void Disposition(SafeFileHandle h, bool remove) {
            IoStatus io;
            if (NtSetInformationFile(h,out io,new byte[]{(byte)(remove ? 1 : 0)},1,13) != 0)
                throw new InvalidOperationException("Disposition refused.");
        }
    }

    public sealed class Unit : IDisposable {
        public readonly Dictionary<string,Entry> Entries = new Dictionary<string,Entry>(StringComparer.Ordinal);
        public readonly Dictionary<string,SafeFileHandle> Folders = new Dictionary<string,SafeFileHandle>(StringComparer.Ordinal);
        public int Files;
        public long Bytes;
        public void Visit(SafeFileHandle parent, string prefix, Entry e, int depth, Budget limit, bool keepFolders) {
            limit.Check();
            if (depth > 16 || e.Skip || e.Written <= 0 || e.Written >= limit.Cutoff)
                throw new InvalidOperationException("Ineligible unit.");
            string path = prefix.Length == 0 ? e.Name : prefix + "\\" + e.Name;
            e.Parent=prefix; Entries.Add(path,e);
            if (!e.Directory) {
                if (e.Created <= 0 || e.Changed <= 0 || e.Created >= limit.Cutoff || e.Changed >= limit.Cutoff ||
                    e.Size < 0 || ++Files > 2000 || e.Size > 21474836480L-Bytes) throw new InvalidOperationException("Ineligible file.");
                Bytes += e.Size;
                return;
            }
            SafeFileHandle dir=Nt.Open(parent,e.Name,1,keepFolders ? 1 : 7,true,false);
            try {
                if (!e.Same(Nt.Stat(dir))) throw new InvalidOperationException("Folder changed.");
                if (keepFolders) Folders.Add(path,dir);
                foreach (Entry child in Nt.Children(dir,limit,null)) Visit(dir,path,child,depth+1,limit,keepFolders);
            } finally { if (!keepFolders || !Folders.ContainsKey(path)) dir.Dispose(); }
        }
        public bool Same(Unit other) {
            if (Entries.Count != other.Entries.Count) return false;
            foreach (var pair in Entries) {
                Entry found;
                if (!other.Entries.TryGetValue(pair.Key,out found) || !pair.Value.Same(found)) return false;
            }
            return true;
        }
        public void Dispose() { foreach (var d in Folders.Values) d.Dispose(); Folders.Clear(); }
    }
}
'@
}

function Open-Entry($parent,[string]$name,[int]$access,[int]$share) {
    [MilepostTemp.Nt]::Open($parent,$name,$access,$share,($access -eq 1),$false)
}
function Read-Children($dirHandle) {
    # Let the caller stop at a budget boundary without materialising a whole root.
    [MilepostTemp.Cursor]::new($dirHandle,$budget)
}
function Test-Skip($entry) { $entry.Skip }

function Read-Disk {
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -OperationTimeoutSec 8 -ErrorAction Stop
    if ($disk.DeviceID -ne 'C:' -or $disk.FileSystem -ne 'NTFS' -or $disk.DriveType -ne 3 -or
        $null -eq $disk.FreeSpace -or $disk.Size -le 0 -or $disk.FreeSpace -lt 0 -or
        $disk.FreeSpace -gt $disk.Size -or $disk.Size -gt 9007199254740992L) { throw 'Invalid disk reading.' }
    $disk
}
function Test-Profile($p) {
    $p.Special -eq $false -and $p.Loaded -eq $false -and $p.RoamingConfigured -eq $false -and
        $p.SID -cmatch '\AS-1-(?:5-21|12-1)(?:-[0-9]{1,10}){4}\z' -and
        $p.LocalPath -imatch ('\A' + [regex]::Escape($UsersRoot) + '\\[^\\/:]+\z') -and
        [IO.Path]::GetFullPath($p.LocalPath) -ceq $p.LocalPath
}
function Get-Roots {
    if ([IO.Path]::GetDirectoryName($WindowsTemp) -cne $SystemRoot) { throw 'Invalid Windows Temp root.' }
    [pscustomobject]@{Path=$WindowsTemp; Profile=$null; Ids=@(); Halted=$false}
    if ($os.ProductType -ne 1) { return }
    try { $profiles = @(Get-CimInstance Win32_UserProfile -OperationTimeoutSec 8 -ErrorAction Stop) } catch { return }
    foreach ($p in $profiles) {
        if (Test-Profile $p) {
            [pscustomobject]@{Path=[IO.Path]::Combine($p.LocalPath,$ProfileTempTail); Profile=$p; Ids=@(); Halted=$false}
        }
    }
}
function Confirm-SignedOut($root) {
    if ($null -eq $root.Profile) { return }
    $sid = $root.Profile.SID
    try {
        $current = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -OperationTimeoutSec 8 -ErrorAction Stop)
        if ($current.Count -ne 1 -or !(Test-Profile $current[0]) -or $current[0].SID -cne $sid -or
            $current[0].LocalPath -cne $root.Profile.LocalPath) { throw 'Profile no longer eligible.' }
    } catch { $root.Halted = $true; throw }
}
# Walk from the volume handle, including every ancestor of the profile Temp. Pin the chain during delete.
function Open-Root($root,[bool]$deleting,$chain) {
    $volume = [IO.Path]::GetPathRoot($root.Path)
    $names = @('\DosDevices\' + $volume) + @($root.Path.Substring($volume.Length).Split('\'))
    $ids = @()
    $parent = $null
    foreach ($name in $names) {
        $share = if ($deleting) { 3 } else { 7 }
        $handle = Open-Entry $parent $name 1 $share
        $chain.Add($handle)
        $info = [MilepostTemp.Nt]::Stat($handle)
        if (!$info.Directory -or (Test-Skip $info) -or ($deleting -and $info.Id -ne $root.Ids[$ids.Count])) { throw 'Root changed.' }
        $ids += $info.Id
        $parent = $handle
    }
    if (!$deleting) { $root.Ids = $ids }
    $parent
}
function Measure-Unit($rootHandle,$child,[bool]$keepFolders=$false) {
    $unit = New-Object MilepostTemp.Unit
    try { $unit.Visit($rootHandle,'',$child,1,$budget,$keepFolders); $unit }
    catch { $unit.Dispose(); throw }
}

function Remove-Unit($root,$candidate) {
    $chain = [Collections.Generic.List[IDisposable]]::new()
    $handles = [Collections.Generic.List[object]]::new()
    $opened = $null
    $again = $null
    $marked = 0
    try {
        Confirm-SignedOut $root
        $parent = Open-Root $root $true $chain
        $child = @([MilepostTemp.Nt]::Children($parent,$budget,$candidate.Name))
        if ($child.Count -ne 1) { return }
        $opened = Measure-Unit $parent $child[0] $true
        if (!$candidate.Unit.Same($opened)) { return }
        foreach ($entry in $opened.Entries.Values) {
            if ($entry.Directory) { continue }
            $budget.Check()
            $dir = if ($entry.Parent) { $opened.Folders[$entry.Parent] } else { $parent }
            $h = Open-Entry $dir $entry.Name 0x10000 0
            $handles.Add([pscustomobject]@{Handle=$h; Parent=$dir; Entry=$entry})
        }
        # Repeat the complete listing with all files held, then verify each file on its handle.
        $second = Open-Root $root $true $chain
        $child = @([MilepostTemp.Nt]::Children($second,$budget,$candidate.Name))
        if ($child.Count -ne 1) { return }
        $again = Measure-Unit $second $child[0]
        if (!$opened.Same($again)) { return }
        foreach ($file in $handles) {
            $budget.Check()
            if (!$file.Entry.Same([MilepostTemp.Nt]::Stat($file.Handle))) { return }
        }
        Confirm-SignedOut $root
        foreach ($file in $handles) {
            $budget.Check()
            if ($marked -gt 0 -and $marked % 500 -eq 0) { Confirm-SignedOut $root }
            # Standard disposition stays reversible until close. If any mark fails, clear them all.
            [MilepostTemp.Nt]::Disposition($file.Handle,$true)
            $marked++
        }
        $budget.Check()
        $marked = 0
        foreach ($file in $handles) {
            $file.Handle.Dispose()
            if ($budget.Clock.Elapsed.TotalSeconds -ge 240) { continue }
            try {
                $check = [MilepostTemp.Nt]::Open($file.Parent,$file.Entry.Name,0,7,$false,$true)
                if ($null -eq $check) { $counts.Removed++ } else { $check.Dispose() }
            } catch { }
        }
    } finally {
        try {
            for ($i=0; $i -lt $marked; $i++) { [MilepostTemp.Nt]::Disposition($handles[$i].Handle,$false) }
        } finally {
            foreach ($file in $handles) { $file.Handle.Dispose() }
            if ($null -ne $again) { $again.Dispose() }
            if ($null -ne $opened) { $opened.Dispose() }
            foreach ($handle in $chain) { $handle.Dispose() }
        }
    }
}

try {
    $os = Get-CimInstance Win32_OperatingSystem -Property ProductType,SystemDrive -OperationTimeoutSec 8 -ErrorAction Stop
    if ($os.SystemDrive -ine 'C:' -or $os.ProductType -notin 1,2,3) { throw 'Unsupported system.' }
    $disk = Read-Disk
    Get-FileApi
    $budget = [MilepostTemp.Budget]::new($clock,100)
    $units = [Collections.Generic.List[object]]::new()
    $bytes = 0L
    $files = 0
    :roots foreach ($root in (Get-Roots)) {
        $chain = [Collections.Generic.List[IDisposable]]::new()
        $cursor = $null
        try {
            $dir = Open-Root $root $false $chain
            $cursor = Read-Children $dir
            while (!$budget.Exhausted -and $cursor.MoveNext()) {
                $entry = $cursor.Current
                if ((Test-Skip $entry) -or ($os.ProductType -ne 1 -and $entry.Directory)) { continue }
                try { $unit = Measure-Unit $dir $entry } catch { continue }
                if (!$unit.Files) { continue }
                if ($unit.Files -gt 50000-$files -or $unit.Bytes -gt 20GB-$bytes) { break roots }
                $units.Add([pscustomobject]@{Root=$root; Name=$entry.Name; Unit=$unit})
                $files += $unit.Files
                $bytes += $unit.Bytes
            }
        } catch {
            if (!$budget.Exhausted -and $null -eq $root.Profile) { throw }
        } finally {
            if ($null -ne $cursor) { $cursor.Dispose() }
            foreach ($handle in $chain) { $handle.Dispose() }
        }
        if ($budget.Exhausted) { break }
    }
} catch {
    'The system temporary folders could not be measured. Nothing was changed.'
    exit 1
}
$prestate = [ordered]@{free_bytes=[long]$disk.FreeSpace; size_bytes=[long]$disk.Size; candidate_files=$files; candidate_bytes=$bytes}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress)
if ($bytes -lt 100MB) {
    'Temporary files older than 7 days total less than 100 MB. Nothing was changed.'
    exit 0
}
$budget = [MilepostTemp.Budget]::new($clock,240)
$counts = @{Removed=0}
foreach ($candidate in $units) {
    if ($budget.Clock.Elapsed.TotalSeconds -ge 210 -or $budget.Exhausted) { break }
    if ($candidate.Root.Halted) { continue }
    try {
        Remove-Unit $candidate.Root $candidate
    } catch { continue }
}
if (!$counts.Removed) { 'No temporary file could be removed.'; exit 1 }
'Temporary files removed: {0}.' -f $counts.Removed
try {
    $gain = [Math]::Max(0L,([long](Read-Disk).FreeSpace - [long]$disk.FreeSpace))
    'Space reclaimed: {0} bytes.' -f $gain
} catch { 'Space reclaimed could not be measured.' }
exit 0
PS,
        ],
        ...$driveRepairs,
        [
            'key' => 'maint_memory_helper_restart', 'category' => 'maintenance',
            'name' => 'Maintenance — Windows helper memory recovery',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'On a Windows workstation, checks the largest listed Windows helper. If it uses at least 500 MB and 15% of installed memory, ends one WMI or compatibility helper, or restarts the running Windows Search service. Reports memory totals without application names or paths.',
            'self_heal' => [
                'triggers'=>[['rule_key'=>'mem','metric_key'=>'mem','instance'=>'']],
                'cooldown_min'=>60, 'max_per_day'=>3, 'verification_timeout_min'=>15,
                'circuit_failure_limit'=>3, 'circuit_window_min'=>360, 'tenant_hourly_cap'=>10, 'eligible_seen_within_min'=>5,
            ],
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -OperationTimeoutSec 10
    $prestate = [ordered]@{total_bytes=0L; top_category='none'; helper='none'; helper_bytes=0L; action='none'; reason='not_workstation'}
    if ($os.ProductType -eq 1) {
        try {
            foreach ($module in (Get-CimInstance -ClassName Win32_PhysicalMemory -Property Capacity -OperationTimeoutSec 15)) {
                if ([long]$module.Capacity -le 0) { throw 'Invalid memory reading.' }
                $prestate.total_bytes += [long]$module.Capacity
            }
        } catch { $prestate.total_bytes = 0L }
        if ($prestate.total_bytes -le 0 -or $prestate.total_bytes -gt 9007199254740992L) {
            $computer = Get-CimInstance -ClassName Win32_ComputerSystem -Property TotalPhysicalMemory -OperationTimeoutSec 10
            $prestate.total_bytes = [long]$computer.TotalPhysicalMemory
        }
        if ($prestate.total_bytes -le 0 -or $prestate.total_bytes -gt 9007199254740992L) { throw 'Invalid memory total.' }
        $root = $env:SystemRoot.TrimEnd('\')
        if ($root -notmatch '^[A-Za-z]:\\') { throw 'Windows directory unavailable.' }
        $cmp = [StringComparer]::OrdinalIgnoreCase
        $images = [Collections.Generic.Dictionary[string,string]]::new($cmp)
        $images.Add("$root\System32\wbem\WmiPrvSE.exe", 'WmiPrvSE')
        $images.Add("$root\SysWOW64\wbem\WmiPrvSE.exe", 'WmiPrvSE')
        $images.Add("$root\System32\SearchIndexer.exe", 'SearchIndexer')
        $images.Add("$root\System32\CompatTelRunner.exe", 'CompatTelRunner')
        $largest = -1L
        $target = $null
        $prestate.reason = 'below_threshold'
        foreach ($process in (Get-Process -ErrorAction Stop)) {
            try { $bytes = [long]$process.WorkingSet64 } catch { continue }
            if ($bytes -lt 0 -or $bytes -gt 9007199254740992L) { throw 'Invalid working set.' }
            try { $path = [string]$process.MainModule.FileName } catch { $path = '' }
            $category = 'ordinary_program'
            if ($path.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase)) { $category = 'windows_component' }
            if ($images.ContainsKey($path) -and $cmp.Equals($images[$path], $process.ProcessName)) {
                $category = 'listed_helper'
                if (!$target -or $bytes -gt $prestate.helper_bytes -or ($bytes -eq $prestate.helper_bytes -and $process.Id -lt $target.Id)) {
                    $target = $process
                    $targetPath = $path
                    # Keep the measured process handle alive while checking the remaining processes.
                    $started = $null
                    try {
                        if ($target.Handle.ToInt64() -ne 0) { $started = $target.StartTime }
                    } catch { $started = $null }
                    $prestate.helper = $images[$path]
                    $prestate.helper_bytes = $bytes
                }
            } elseif ($process.ProcessName -in 'WmiPrvSE','SearchIndexer','CompatTelRunner') {
                $category = 'ordinary_program'
            }
            if ($bytes -gt $largest -or ($bytes -eq $largest -and $process.Id -lt $topId)) {
                $largest = $bytes
                $topId = $process.Id
                $prestate.top_category = $category
            }
        }
        if ($prestate.helper_bytes -ge 500MB -and $prestate.helper_bytes * 100L -ge $prestate.total_bytes * 15L) {
            $prestate.reason = 'acted'
            if ($prestate.helper -ceq 'SearchIndexer') {
                function Test-WSearchProcess([int]$processId) {
                    try {
                        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='WSearch'" -Property Name,State,StartMode,ProcessId -OperationTimeoutSec 10
                        return $service.Name -ceq 'WSearch' -and $service.State -eq 'Running' -and
                            $service.StartMode -in 'Auto','Manual','Boot','System' -and $processId -gt 0 -and $service.ProcessId -eq $processId
                    } catch { return $false }
                }
                if (Test-WSearchProcess $target.Id) {
                    $prestate.action = 'restart_service'
                } else { $prestate.reason = 'service_unavailable' }
            } else { $prestate.action = 'end_process' }
        }
    }
} catch {
    'Memory use could not be measured. No memory helper was changed.'
    exit 1
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
if ($prestate.action -ceq 'none') {
    'No memory helper was changed.'
    exit 1
}
try {
    # Hold the live process handle through the action so a recycled PID cannot select another program.
    $live = Get-Process -Id $target.Id -ErrorAction Stop
    if (!$started -or $live.Id -ne $target.Id -or $live.Handle.ToInt64() -eq 0 -or $live.HasExited -or $live.StartTime -ne $started -or
        !$cmp.Equals($live.ProcessName, $prestate.helper) -or
        !$cmp.Equals($live.MainModule.FileName, $targetPath) -or $live.WorkingSet64 -lt 500MB -or
        $live.WorkingSet64 * 100L -lt $prestate.total_bytes * 15L) { throw 'Helper changed.' }
    if ($prestate.action -ceq 'end_process') {
        Stop-Process -InputObject $live -Force -Confirm:$false -ErrorAction Stop
    } else {
        # Restart-Service itself can block. Run the one cmdlet and its status check in this process under one deadline.
        $restartCommand = Get-Command -Name Microsoft.PowerShell.Management\Restart-Service -CommandType Cmdlet -ErrorAction Stop
        $worker = [PowerShell]::Create()
        $pending = $null
        $confirmed = $false
        try {
            $null = $worker.AddCommand($restartCommand).AddParameters(@{
                Name='WSearch'; PassThru=$true; Confirm=$false; ErrorAction='Stop'; WarningAction='SilentlyContinue'
            })
            # In Windows PowerShell 5.1, bind the fixed reader to the worker so its pipeline object
            # stays in that runspace. The caller receives only the refreshed status string.
            $statusReader = $worker.Runspace.SessionStateProxy.InvokeCommand.NewScriptBlock({
                $_.WaitForStatus('Running', [TimeSpan]::FromSeconds(120))
                $_.Refresh()
                [string]$_.Status
            }.ToString())
            $null = $worker.AddCommand('ForEach-Object').AddParameter('Process', $statusReader)
            $deadline = New-TimeSpan -Seconds 120
            if (!(Test-WSearchProcess $live.Id)) { throw 'Service changed.' }
            $restartClock = [Diagnostics.Stopwatch]::StartNew()
            $pending = $worker.BeginInvoke()
            $remaining = $deadline - $restartClock.Elapsed
            if ($remaining -gt [TimeSpan]::Zero -and $pending.AsyncWaitHandle.WaitOne($remaining)) {
                $result = $worker.EndInvoke($pending)
                $confirmed = !$worker.HadErrors -and $result.Count -eq 1 -and [string]$result[0] -ceq 'Running'
            } else {
                $null = $worker.BeginStop($null, $null)
            }
        } finally {
            # Disposing a still-running cmdlet can wait again. The agent owns this one-shot PowerShell host.
            if (!$pending -or $pending.IsCompleted) { $worker.Dispose() }
        }
        if (!$confirmed) {
            'Windows Search could not be confirmed running within the time limit.'
            exit 1
        }
    }
} catch {
    'The memory helper action could not be completed.'
    exit 1
}
'The memory helper action completed.'
exit 0
PS,
        ],
        [
            'key' => 'maint_cpu_helper_restart', 'category' => 'maintenance',
            'name' => 'Maintenance — Windows helper CPU recovery',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Measures CPU use on a Windows workstation for 10 seconds. Measured processes together must use at least 75% of total CPU. One listed helper must use at least 25% and lead every other process when shares are rounded down to whole percentages. If it still uses at least 25% on a five-second recheck, the script ends that WMI or compatibility process or restarts its Windows Search service. The report contains only fixed categories and counts.',
            'self_heal' => [
                'triggers'=>[['rule_key'=>'cpu','metric_key'=>'cpu','instance'=>'']],
                'cooldown_min'=>60, 'max_per_day'=>3, 'verification_timeout_min'=>15,
                'circuit_failure_limit'=>3, 'circuit_window_min'=>360, 'tenant_hourly_cap'=>10, 'eligible_seen_within_min'=>5,
            ],
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function Read-CpuSample($process) {
    if ($clock.Elapsed.TotalSeconds -gt 60) { throw 'Process sampling timed out.' }
    try {
        $started = $process.StartTime
        $cpu = $process.TotalProcessorTime
        if ($started -is [datetime] -and $cpu -is [timespan] -and $cpu.Ticks -ge 0) {
            return @{Started=$started; Cpu=$cpu.Ticks; At=$clock.Elapsed.Ticks}
        }
    } catch { }
}
function Get-CpuShare($before, $after) {
    if (!$before -or !$after -or $before.Started -ne $after.Started -or
        $after.At -le $before.At -or $after.Cpu -lt $before.Cpu) { return $null }
    return 100.0 * ($after.Cpu - $before.Cpu) / (($after.At - $before.At) * [double]$processors)
}
function Get-LiveCpuSample {
    try {
        $live = Get-Process -Id $targetId
        if ($held.Id -ne $targetId -or $selected.Handle -in 0,-1 -or $held.Handle.ToInt64() -ne $selected.Handle -or
            $held.HasExited -ne $false -or $held.StartTime -ne $selected.Started -or
            $live.Id -ne $targetId -or $live.Handle.ToInt64() -in 0,-1 -or $live.HasExited -ne $false -or
            !$cmp.Equals($live.ProcessName, $prestate.helper) -or !$cmp.Equals($live.MainModule.FileName, $selected.Path)) { return }
        $sample = Read-CpuSample $live
        if ($sample -and $sample.Started -eq $selected.Started) { return $sample }
    } catch { }
}
function Measure-HelperCpu {
  $root = $env:SystemRoot.TrimEnd('\')
  if ($root -notmatch '^[A-Za-z]:\\') { throw 'Windows directory unavailable.' }
  $images = [hashtable]::new(@{
    "$root\System32\wbem\WmiPrvSE.exe" = 'WmiPrvSE'
    "$root\SysWOW64\wbem\WmiPrvSE.exe" = 'WmiPrvSE'
    "$root\System32\SearchIndexer.exe" = 'SearchIndexer'
    "$root\System32\CompatTelRunner.exe" = 'CompatTelRunner'
  }, $cmp)
  $first = @{}
  foreach ($process in (Get-Process)) {
    if ($process.Id -le 0) { continue }
    $sample = Read-CpuSample $process
    if (!$sample) { continue }
    $first[$process.Id] = $sample
    try {
      $name = $process.ProcessName
      if ($name -notin $images.Values) { continue }
      $path = [string]$process.MainModule.FileName
      if (!$cmp.Equals($images[$path], $name)) { continue }
      $sample.Held = $process
      $sample.Path = $path
      $sample.Handle = $process.Handle.ToInt64()
    } catch { $sample.Handle = 0 }
  }
  Start-Sleep -Seconds 10
  $total = 0.0
  $topShare = $helperShare = -1.0
  $prestate.reason = 'below_threshold'
  foreach ($process in (Get-Process)) {
    $id = $process.Id
    $before = $first[$id]
    if (!$before) { continue }
    $share = Get-CpuShare $before (Read-CpuSample $process)
    if ($null -eq $share) { continue }
    $total += $share
    $before.Percent = [int][Math]::Floor([Math]::Min(100.0, $share))
    try { $path = [string]$process.MainModule.FileName } catch { $path = '' }
    try { $name = [string]$process.ProcessName } catch { $name = '' }
    $category = 'ordinary_program'
    if ($before.Held -and $cmp.Equals($before.Path, $path) -and $cmp.Equals($images[$path], $name)) {
      $category = 'listed_helper'
      if ($share -gt $helperShare -or ($share -eq $helperShare -and $id -lt $selected.Held.Id)) {
        $helperShare = $share
        $selected = $before
        $prestate.helper = $images[$path]
        $prestate.helper_cpu_pct = $before.Percent
      }
    } elseif ($id -eq 4 -or ($name -notin $images.Values -and
        $path.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase))) { $category = 'windows_component' }
    if ($share -gt $topShare -or ($share -eq $topShare -and $id -lt $topId)) {
      $topShare = $share
      $topId = $id
      $prestate.top_category = $category
    }
  }
  if ($clock.Elapsed.TotalSeconds -gt 60) { throw 'Process sampling timed out.' }
  $prestate.total_cpu_pct = [int][Math]::Floor([Math]::Min(100.0, $total))
  if ($prestate.helper_cpu_pct -lt 25) { return }
  $prestate.reason = 'not_main_cause'
  if ($prestate.total_cpu_pct -ge 75 -and @($first.Values.Percent -ge $prestate.helper_cpu_pct).Count -eq 1) { return $selected }
}
function Invoke-WSearchHelper([int]$processId, [bool]$restart) {
    try {
        $service = Get-CimInstance -ClassName Win32_Service -Filter 'Name=''WSearch''' -Property Name,State,StartMode,ProcessId -OperationTimeoutSec 10 -ErrorAction Stop
        if ($processId -le 0 -or $service.Name -cne 'WSearch' -or $service.State -ne 'Running' -or
            $service.StartMode -notin 'Auto','Manual','Boot','System' -or $service.ProcessId -ne $processId) { return 'changed' }
    } catch { return 'changed' }
    if (!$restart) { return 'ready' }
    $timer = New-Object Diagnostics.Stopwatch
    $timer.Start()
    $search = Restart-Service -Name WSearch -PassThru -Confirm:$false -ErrorAction Stop -WarningAction SilentlyContinue
    while ($timer.Elapsed.TotalSeconds -lt 150) {
        $search.Refresh()
        if ($search.Status -eq 'Running') { return 'running' }
        Start-Sleep -Milliseconds 250
    }
    exit 1
}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -OperationTimeoutSec 10
    $prestate = [ordered]@{logical_processors=1; total_cpu_pct=0; top_category='none'; helper='none'; helper_cpu_pct=0; action='none'; reason='not_workstation'}
    if ($os.ProductType -eq 1) {
        $computer = Get-CimInstance -ClassName Win32_ComputerSystem -Property NumberOfLogicalProcessors -OperationTimeoutSec 10
        $count = $computer.NumberOfLogicalProcessors
        if ([string]$count -notmatch '\A[0-9]{1,5}\z' -or [int]$count -lt 1 -or [int]$count -gt 65536) { throw 'Invalid CPU count.' }
        $processors = [int]$count
        $prestate.logical_processors = $processors
        $cmp = [StringComparer]::OrdinalIgnoreCase
        $clock = New-Object -TypeName System.Diagnostics.Stopwatch
        $clock.Start()
        $selected = Measure-HelperCpu
        if ($selected) {
            $held = $selected.Held
            $targetId = $held.Id
            $prestate.reason = 'acted'
            if ($prestate.helper -cne 'SearchIndexer') { $prestate.action = 'end_process' }
            elseif ((Invoke-WSearchHelper $targetId $false) -ceq 'ready') { $prestate.action = 'restart_service' }
            else { $prestate.reason = 'service_unavailable' }
        }
    }
} catch {
    'CPU use could not be measured. No CPU helper was changed.'
    exit 1
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
if ($prestate.action -ceq 'none') {
    'No CPU helper was changed.'
    exit 1
}
try {
    $clock.Restart()
    $before = Get-LiveCpuSample
    if ($before) {
        Start-Sleep -Seconds 5
        $freshShare = Get-CpuShare $before (Get-LiveCpuSample)
    }
    if (!$before -or $null -eq $freshShare -or $freshShare -lt 25) {
        'The helper changed. No CPU helper was changed.'
        exit 1
    }
    if ($prestate.action -ceq 'end_process') {
        Stop-Process -InputObject $held -Force -Confirm:$false -ErrorAction Stop
    } else {
        $restartBody = (Get-Command -Name Invoke-WSearchHelper -CommandType Function).Definition
        $worker = New-Object -TypeName System.Diagnostics.Process
        $launched = $false
        try {
            $info = $worker.StartInfo
            $info.FileName = [IO.Path]::Combine($PSHOME, 'powershell.exe')
            $info.Arguments = '-NoProfile -NonInteractive -Command "& {' + $restartBody + '} ' + [int]$targetId + ' $true"'
            $info.UseShellExecute = $false
            $info.CreateNoWindow = $true
            $info.RedirectStandardOutput = $true
            $info.RedirectStandardError = $true
            if (!($launched = $worker.Start())) { throw 'Worker unavailable.' }
            $worker.BeginErrorReadLine()
            $read = $worker.StandardOutput.ReadToEndAsync()
            if (!$worker.WaitForExit(120000)) {
                'Windows Search could not be confirmed running within the time limit.'
                exit 1
            }
            $result = if ($worker.ExitCode -eq 0) { $read.Result.Trim() }
            if ($result -ceq 'changed') {
                'The helper changed. No CPU helper was changed.'
                exit 1
            }
            if ($result -cne 'running') { throw 'Restart failed.' }
        } finally {
            try {
                if ($launched -and !$worker.HasExited) {
                    try { $worker.Kill() } finally { [void]$worker.WaitForExit(5000) }
                }
            } catch { }
            try { $worker.Dispose() } catch { }
        }
    }
} catch {
    'The CPU helper action could not be completed.'
    exit 1
}
'The CPU helper action completed.'
exit 0
PS,
        ],
        [
            'key' => 'maint_flush_dns', 'category' => 'maintenance',
            'name' => 'Maintenance — Flush DNS cache',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Clears the local DNS resolver cache. Safe, instant; fixes stale-record name-resolution issues.',
            'body' => <<<'PS'
Clear-DnsClientCache
if ($?) { "DNS client cache flushed."; exit 0 } else { "Failed to flush DNS cache."; exit 1 }
PS,
        ],
        [
            'key' => 'maint_empty_recycle_bin', 'category' => 'maintenance',
            'name' => 'Maintenance — Empty Recycle Bin (all drives)',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Permanently empties the Recycle Bin on every drive for all users. Irreversible for the deleted items.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$before = (Get-ChildItem 'C:\$Recycle.Bin' -Recurse -Force -File | Measure-Object -Sum Length).Sum
Clear-RecycleBin -Force
"Recycle Bin emptied on all drives."
if ($before) { "Approximate space reclaimed: {0:N1} MB" -f ($before / 1MB) }
exit 0
PS,
        ],
        [
            'key' => 'maint_reset_wu_cache', 'category' => 'maintenance',
            'name' => 'Maintenance — Reset Windows Update cache',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Stops the Windows Update services, deletes the SoftwareDistribution download cache, and restarts the services. Fixes many stuck-download / repeated-failure update conditions. Pending downloads restart from scratch.',
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
$svcs = 'wuauserv','bits','cryptsvc'
try {
  foreach ($s in $svcs) { Stop-Service $s -Force -ErrorAction SilentlyContinue }
  $cache = "$env:SystemRoot\SoftwareDistribution\Download"
  if (Test-Path $cache) {
    $size = (Get-ChildItem $cache -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Sum Length).Sum
    Remove-Item "$cache\*" -Recurse -Force -ErrorAction SilentlyContinue
    "Update download cache cleared ({0:N1} MB)." -f ($size / 1MB)
  } else { "Update download cache folder not present." }
} finally {
  foreach ($s in $svcs) { Start-Service $s -ErrorAction SilentlyContinue }
}
$down = $svcs | Where-Object { (Get-Service $_).Status -ne 'Running' }
if ($down) { "WARNING: not running after restart: $($down -join ', ')"; exit 1 }
"Windows Update services restarted."
exit 0
PS,
        ],
        [
            'key' => 'maint_component_cleanup', 'category' => 'maintenance',
            'name' => 'Maintenance — Component store cleanup (WinSxS)',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Starts DISM StartComponentCleanup DETACHED (it commonly runs 10–30 minutes, beyond the agent\'s 5-minute job window) to reclaim WinSxS disk space. Reports "started"; results land in the DISM log.',
            'body' => <<<'PS'
$log = "$env:SystemRoot\Temp\milepost-componentcleanup.log"
$p = Start-Process -FilePath dism.exe -ArgumentList '/Online','/Cleanup-Image','/StartComponentCleanup' `
     -WindowStyle Hidden -RedirectStandardOutput $log -PassThru
if ($p) {
  "DISM StartComponentCleanup STARTED (detached, PID $($p.Id))."
  "It typically runs 10-30 minutes. Output: $log (and %WinDir%\Logs\DISM\dism.log)."
  exit 0
}
"Failed to start DISM."; exit 1
PS,
        ],
        [
            'key' => 'maint_clear_browser_caches', 'category' => 'maintenance',
            'name' => 'Maintenance — Clear Edge/Chrome browser caches',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Deletes the HTTP cache folders (Cache/Code Cache only — never cookies, history, or passwords) for Edge and Chrome across all local user profiles. Browsers in use may hold locks; locked files are skipped.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$freed = 0L
$rel = @(
  'AppData\Local\Microsoft\Edge\User Data\*\Cache\Cache_Data',
  'AppData\Local\Microsoft\Edge\User Data\*\Code Cache',
  'AppData\Local\Google\Chrome\User Data\*\Cache\Cache_Data',
  'AppData\Local\Google\Chrome\User Data\*\Code Cache'
)
foreach ($u in (Get-ChildItem 'C:\Users' -Directory)) {
  foreach ($r in $rel) {
    foreach ($dir in (Resolve-Path (Join-Path $u.FullName $r))) {
      $files = Get-ChildItem $dir.Path -Recurse -Force -File
      $freed += ($files | Measure-Object -Sum Length).Sum
      $files | Remove-Item -Force
    }
  }
}
"Browser cache cleanup complete (cookies/history/passwords untouched)."
"Approximate space reclaimed: {0:N1} MB" -f ($freed / 1MB)
exit 0
PS,
        ],
        [
            'key' => 'maint_restart_wu_services', 'category' => 'maintenance',
            'name' => 'Maintenance — Restart Windows Update services',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Restarts wuauserv, BITS, and cryptsvc without clearing any cache. A lighter first step than the full cache reset.',
            'body' => <<<'PS'
$fail = @()
foreach ($s in 'wuauserv','bits','cryptsvc') {
  Restart-Service $s -Force -ErrorAction SilentlyContinue
  $st = (Get-Service $s).Status
  "$s : $st"
  if ($st -ne 'Running') { $fail += $s }
}
if ($fail) { "FAILED to reach Running: $($fail -join ', ')"; exit 1 }
"All Windows Update services restarted."
exit 0
PS,
        ],
        [
            'key' => 'maint_time_resync', 'category' => 'maintenance',
            'name' => 'Maintenance — Force time resynchronization',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Forces a Windows Time service resync (w32tm /resync). Fixes Kerberos/TLS failures caused by clock drift. Starts the time service first if stopped.',
            'body' => <<<'PS'
if ((Get-Service w32time).Status -ne 'Running') { Start-Service w32time; Start-Sleep -Seconds 2 }
$out = w32tm /resync /force 2>&1
$out
w32tm /query /status 2>&1 | Select-String 'Source|Last Successful Sync'
if ($LASTEXITCODE -eq 0) { "Time resync completed."; exit 0 }
"Time resync FAILED (exit $LASTEXITCODE)."; exit 1
PS,
        ],
        [
            'key' => 'maint_gpupdate', 'category' => 'maintenance',
            'name' => 'Maintenance — Force Group Policy update',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Runs gpupdate /force for the computer (machine policy; user policy needs an interactive session). Domain-joined machines only; harmless elsewhere.',
            'body' => <<<'PS'
$out = gpupdate /target:computer /force 2>&1
$out
if ($LASTEXITCODE -eq 0) { "Machine Group Policy refreshed."; exit 0 }
"gpupdate exited $LASTEXITCODE."; exit 1
PS,
        ],
        [
            'key' => 'maint_clear_print_queue', 'category' => 'maintenance',
            'name' => 'Maintenance — Clear print queue',
            'language' => 'powershell', 'risk_level' => 'high',
            'description' => 'Stops and restarts the Print Spooler. Every pending print job on this computer is discarded for every user. This cannot be undone. People must print again.',
            'self_heal' => [
                'triggers' => [
                    ['rule_key' => 'custom_print_jobs_stuck:Spooler', 'metric_key' => 'custom_print_jobs_stuck', 'instance' => 'Spooler'],
                ],
                'cooldown_min' => 1440, 'max_per_day' => 1,
                'verification_timeout_min' => 60,
                'circuit_failure_limit' => 2, 'circuit_window_min' => 1440,
                'tenant_hourly_cap' => 1, 'eligible_seen_within_min' => 5,
            ],
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$service = Get-Service -Name Spooler -ErrorAction Stop
$prestate = [ordered]@{ name = [string]$service.Name; status = [string]$service.Status; job_files = (Get-ChildItem -LiteralPath "$env:SystemRoot\System32\spool\PRINTERS" -File -Force | Measure-Object).Count }
if ($prestate.name -cne 'Spooler' -or $prestate.status -cnotin 'Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused' -or $prestate.job_files -gt 1000000) {
  throw 'Print queue state is unavailable.'
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
$ErrorActionPreference = 'SilentlyContinue'
Stop-Service Spooler -Force
$q = "$env:SystemRoot\System32\spool\PRINTERS"
$n = (Get-ChildItem $q -File | Measure-Object).Count
Remove-Item "$q\*" -Force
Start-Service Spooler
if ((Get-Service Spooler).Status -eq 'Running') { "Print queue cleared ($n job file(s) removed); spooler running."; exit 0 }
"Spooler FAILED to restart after clearing the queue."; exit 1
PS,
        ],
        [
            'key' => 'maint_milepost_disposable_staging_cleanup', 'category' => 'maintenance',
            'name' => 'Maintenance — Remove abandoned Milepost installer staging',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Deletes only abandoned, disposable .staging-* directories older than 7 days beneath Milepost\'s protected InstallerCache. Retained verified MSI repair sources and every Agent cache/state directory are explicitly outside its scope.',
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
try {
  $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
  if ([string]::IsNullOrWhiteSpace($programData)) { throw 'ProgramData is unavailable.' }
  $root = [IO.Path]::GetFullPath((Join-Path (Join-Path $programData '8WestIT') 'InstallerCache')).TrimEnd('\')
  if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    'Milepost InstallerCache is not present; nothing to clean.'
    exit 0
  }
  $rootItem = Get-Item -LiteralPath $root -Force
  if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'InstallerCache is a reparse point; cleanup refused.'
  }

  $cutoffUtc = (Get-Date).ToUniversalTime().AddDays(-7)
  $candidates = @(Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object {
    $_.Name -cmatch '^\.staging-[a-f0-9]{32}$' -and $_.LastWriteTimeUtc -lt $cutoffUtc
  } | Sort-Object LastWriteTimeUtc | Select-Object -First 20)
  $removed = 0; $skipped = 0
  foreach ($candidate in $candidates) {
    $full = [IO.Path]::GetFullPath($candidate.FullName).TrimEnd('\')
    $parent = [IO.Path]::GetDirectoryName($full).TrimEnd('\')
    if (-not [string]::Equals($parent, $root, [StringComparison]::OrdinalIgnoreCase)) { $skipped++; continue }
    if (($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $skipped++; continue }

    # Walk explicitly so no descendant junction is traversed before it is inspected. Build an exact
    # deletion list, cap it at 1,000 entries, then delete files/directories without -Recurse.
    $stack = New-Object System.Collections.Stack
    $files = New-Object 'System.Collections.Generic.List[string]'
    $dirs = New-Object 'System.Collections.Generic.List[string]'
    $stack.Push($full)
    $entryCount = 0; $unsafe = $false
    while ($stack.Count -gt 0 -and -not $unsafe) {
      $dir = [string]$stack.Pop()
      foreach ($child in @(Get-ChildItem -LiteralPath $dir -Force)) {
        $entryCount++
        if ($entryCount -gt 1000) { $unsafe = $true; break }
        if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $unsafe = $true; break }
        $childFull = [IO.Path]::GetFullPath($child.FullName).TrimEnd('\')
        if (-not $childFull.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) {
          $unsafe = $true; break
        }
        if ($child.PSIsContainer) {
          [void]$dirs.Add($childFull)
          $stack.Push($childFull)
        } else {
          [void]$files.Add($childFull)
        }
      }
    }
    if ($unsafe) { $skipped++; continue }

    foreach ($file in $files) { Remove-Item -LiteralPath $file -Force }
    foreach ($dir in @($dirs | Sort-Object { $_.Length } -Descending)) {
      Remove-Item -LiteralPath $dir -Force
    }
    Remove-Item -LiteralPath $full -Force
    $removed++
  }
  "Disposable installer staging cleanup complete: removed=$removed skipped=$skipped."
  exit 0
} catch {
  'Disposable installer staging cleanup failed safely; no retained repair source was targeted.'
  exit 1
}
PS,
        ],

        /* ══ Diagnostics & info (read-only) ══════════════════════════════════════════════════════ */

        [
            'key' => 'diag_system_health', 'category' => 'diagnostics',
            'name' => 'Diagnostics — System health report',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only snapshot: OS/build, uptime, CPU load, memory pressure, per-volume free space, and the top 5 processes by CPU and by memory. Changes nothing.',
            'body' => <<<'PS'
$os = Get-CimInstance Win32_OperatingSystem
"=== System ==="
"Host          : $env:COMPUTERNAME"
"OS            : $($os.Caption) (build $($os.BuildNumber))"
"Last boot     : $($os.LastBootUpTime)  (uptime: $((Get-Date) - $os.LastBootUpTime))"
"=== CPU / Memory ==="
"CPU load      : $((Get-CimInstance Win32_Processor | Measure-Object -Average LoadPercentage).Average)%"
"Memory        : {0:N1} GB free of {1:N1} GB ({2:N0}% used)" -f ($os.FreePhysicalMemory/1MB), ($os.TotalVisibleMemorySize/1MB), (100 - 100*$os.FreePhysicalMemory/$os.TotalVisibleMemorySize)
"=== Volumes ==="
Get-Volume | Where-Object DriveLetter | ForEach-Object {
  "{0}: {1,8:N1} GB free of {2,8:N1} GB" -f $_.DriveLetter, ($_.SizeRemaining/1GB), ($_.Size/1GB)
}
"=== Top 5 by CPU ==="
Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 | ForEach-Object { "{0,-30} CPU(s): {1,10:N1}" -f $_.ProcessName, $_.CPU }
"=== Top 5 by memory ==="
Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 | ForEach-Object { "{0,-30} {1,8:N0} MB" -f $_.ProcessName, ($_.WorkingSet64/1MB) }
exit 0
PS,
        ],
        [
            'key' => 'diag_disk_space', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Disk space usage report',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: per-volume usage plus the 15 largest first-level folders under C:\ (and their sizes), and common space hogs (temp, update cache, recycle bin, shadow storage). Bounded scan; changes nothing. When run on a schedule, any fixed volume over 10 GB with under 10% free prints the MP-ALERT: marker, which opens an alert (and via Phase 8.1 a Safeharbor ticket) until a clean run resolves it.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
"=== Volumes ==="
Get-Volume | Where-Object DriveLetter | ForEach-Object {
  "{0}: {1,8:N1} GB free / {2,8:N1} GB ({3:N0}% free)" -f $_.DriveLetter, ($_.SizeRemaining/1GB), ($_.Size/1GB), (100*$_.SizeRemaining/[math]::Max(1,$_.Size))
}
$low = @(Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.Size -gt 10GB } | ForEach-Object {
  $pct = 100*$_.SizeRemaining/[math]::Max(1,$_.Size)
  if ($pct -lt 10) { "{0}: {1:N1}% free ({2:N1} GB of {3:N0} GB)" -f $_.DriveLetter, $pct, ($_.SizeRemaining/1GB), ($_.Size/1GB) }
})
if ($low.Count -gt 0) { "LOW DISK SPACE: $($low -join '; ')"; "MP-ALERT: Low disk space — $($low -join '; ')" }
"=== Largest top-level folders on C:\ ==="
Get-ChildItem 'C:\' -Directory -Force | ForEach-Object {
  $sz = (Get-ChildItem $_.FullName -Recurse -Force -File | Measure-Object -Sum Length).Sum
  if (-not $sz) { $sz = 0 }
  [pscustomobject]@{ Folder = $_.FullName; GB = [math]::Round($sz/1GB, 2) }
} | Sort-Object GB -Descending | Select-Object -First 15 | ForEach-Object { "{0,-40} {1,8:N2} GB" -f $_.Folder, $_.GB }
"=== Known space hogs ==="
foreach ($p in "$env:SystemRoot\Temp", "$env:SystemRoot\SoftwareDistribution\Download", 'C:\$Recycle.Bin') {
  $sz = (Get-ChildItem $p -Recurse -Force -File | Measure-Object -Sum Length).Sum
  if (-not $sz) { $sz = 0 }
  "{0,-45} {1,8:N1} MB" -f $p, ($sz/1MB)
}
vssadmin list shadowstorage 2>&1 | Select-String 'Used|Allocated' | ForEach-Object { $_.Line.Trim() }
exit 0
PS,
        ],
        [
            'key' => 'diag_network', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Network connectivity report',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: active adapter config (IP, gateway, DNS), gateway/8.8.8.8 ping, and DNS resolution test. No configuration is changed.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
"=== Active adapters ==="
Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object {
  "Adapter : $($_.InterfaceAlias)"
  "  IPv4    : $($_.IPv4Address.IPAddress -join ', ')"
  "  Gateway : $($_.IPv4DefaultGateway.NextHop -join ', ')"
  "  DNS     : $(($_.DNSServer | Where-Object AddressFamily -eq 2).ServerAddresses -join ', ')"
}
"=== Reachability ==="
$gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop
foreach ($t in @($gw, '8.8.8.8') | Where-Object { $_ }) {
  $r = Test-Connection $t -Count 2 -Quiet
  "{0,-16} : {1}" -f $t, ($(if ($r) {'REACHABLE'} else {'UNREACHABLE'}))
}
"=== DNS resolution ==="
$d = Resolve-DnsName 'www.microsoft.com' -Type A
if ($d) { "www.microsoft.com resolves ($(($d | Where-Object IPAddress | Select-Object -First 2).IPAddress -join ', '))" }
else    { "DNS resolution FAILED for www.microsoft.com" }
exit 0
PS,
        ],
        [
            'key' => 'diag_restart_signal_state', 'category' => 'diagnostics',
            'name' => 'Check — Restart signal state', 'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Reads Windows servicing, update, file and computer rename indicators and uptime to explain a restart signal.',
            // The receipt and first-probe checks compare the exact LF catalog digest.
            'body' => str_replace("\r\n","\n","try {\n" . $restartReadings . "\n" . <<<'PS'
$os = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -ErrorAction Stop
if ($os.ProductType -notin 1,2,3) { throw 'Unreadable computer type.' }
$reg = @{Namespace='root/default'; ClassName='StdRegProv'; ErrorAction='Stop'}
$files = Invoke-CimMethod @reg -MethodName GetMultiStringValue -Arguments @{
    hDefKey=[uint32]2147483650; sSubKeyName='SYSTEM\CurrentControlSet\Control\Session Manager'; sValueName='PendingFileRenameOperations'
}
if ($files.ReturnValue -isnot [uint32] -or $files.ReturnValue -notin 0,2 -or
    ($files.ReturnValue -eq 0 -and $files.sValue -isnot [string[]])) { throw 'Unreadable file rename state.' }
$names = foreach ($key in 'ActiveComputerName','ComputerName') {
    $name = Invoke-CimMethod @reg -MethodName GetStringValue -Arguments @{
        hDefKey=[uint32]2147483650; sSubKeyName="SYSTEM\CurrentControlSet\Control\ComputerName\$key"; sValueName='ComputerName'
    }
    if ($name.ReturnValue -isnot [uint32] -or $name.ReturnValue -ne 0 -or
        $name.sValue -isnot [string] -or [string]::IsNullOrWhiteSpace($name.sValue)) { throw 'Unreadable computer rename state.' }
    $name.sValue
}
$state = [ordered]@{workstation=($os.ProductType -eq 1); cbs_pending=$pending[0]; wu_pending=$pending[1];
    file_renames=($files.ReturnValue -eq 0 -and @($files.sValue -ne '').Count -gt 0);
    rename_pending=($names[0] -ne $names[1]); uptime_days=$days}
'MP-CHECK-V1 ' + ($state | ConvertTo-Json -Compress)
exit 0
} catch {
    'The Windows restart indicators could not be read.'
    exit 1
}
PS),
        ],
        [
            'key' => 'diag_pending_reboot', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Pending reboot check',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'This read-only registry check prints MP-ALERT: when Component Based Servicing (RebootPending), Windows Update (RebootRequired), or a pending computer rename requires a restart. Pending file renames alone are informational. On a schedule, the marker opens an alert and can open a Safeharbor ticket. A successful run without the marker resolves the alert. The check never restarts the computer.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$reasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Component Based Servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
$pendingFileRenames = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations).PendingFileRenameOperations
$an = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName').ComputerName
$cn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName
if ($an -and $cn -and $an -ne $cn) { $reasons += "Computer rename ($an -> $cn)" }
if ($reasons) {
    $reasonText = $reasons -join '; '
    "REBOOT PENDING. Reasons: $reasonText"
    "MP-ALERT: Reboot pending — $reasonText"
} elseif ($pendingFileRenames) {
    'Pending file renames were found. They do not require a restart on their own.'
} else {
    'No reboot pending.'
}
exit 0
PS,
        ],
        [
            'key' => 'diag_eventlog_errors', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Event log error summary (24h)',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: summarizes Error and Critical events from the System and Application logs over the last 24 hours, grouped by source, with the 10 most recent messages. When run on a schedule, any Critical event, or 25+ Error/Critical events in 24h, prints the MP-ALERT: marker, which opens an alert (and via Phase 8.1 a Safeharbor ticket) until a clean run resolves it.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddHours(-24)
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'System','Application'; Level = 1,2; StartTime = $since }
if (-not $ev) { "No Error/Critical events in System/Application in the last 24 hours."; exit 0 }
"Total Error/Critical events (24h): $($ev.Count)"
$crit = @($ev | Where-Object { $_.Level -eq 1 }).Count
if ($crit -ge 1 -or $ev.Count -ge 25) {
  $top = ($ev | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 1).Name
  "SIGNAL THRESHOLD REACHED: $crit Critical / $($ev.Count) Error+Critical in 24h (top source: $top)"
  "MP-ALERT: Event log errors — $crit Critical, $($ev.Count) total in 24h (top source: $top)"
}
"=== By source ==="
$ev | Group-Object ProviderName | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "{0,5}  {1}" -f $_.Count, $_.Name }
"=== 10 most recent ==="
$ev | Select-Object -First 10 | ForEach-Object {
  $msg = ($_.Message -split "`n")[0]
  "{0:u}  [{1}] {2}: {3}" -f $_.TimeCreated, $_.LevelDisplayName, $_.ProviderName, $msg
}
exit 0
PS,
        ],
        [
            'key' => 'diag_disk_health', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Physical disk health (SMART)',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: physical disk health status plus storage reliability counters (wear, read/write errors, temperature) where the hardware exposes them.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$bad = 0
foreach ($d in Get-PhysicalDisk) {
  "Disk  : $($d.FriendlyName)  ($([math]::Round($d.Size/1GB)) GB, $($d.MediaType))"
  "  Health: $($d.HealthStatus)   Operational: $($d.OperationalStatus)"
  if ($d.HealthStatus -ne 'Healthy') { $bad++ }
  $r = $d | Get-StorageReliabilityCounter
  if ($r) {
    "  Wear: $($r.Wear)%  Temp: $($r.Temperature)C  ReadErrors(total): $($r.ReadErrorsTotal)  WriteErrors(total): $($r.WriteErrorsTotal)  PowerOnHours: $($r.PowerOnHours)"
  }
}
if ($bad) { "WARNING: $bad disk(s) NOT healthy."; exit 1 }
"All physical disks report Healthy."
exit 0
PS,
        ],
        [
            'key' => 'diag_battery_health', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Battery health',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: battery presence, charge level, and design-vs-full-charge capacity (wear) from WMI where exposed. Reports "no battery" on desktops.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$b = Get-CimInstance Win32_Battery
if (-not $b) { "No battery detected (desktop or unsupported hardware)."; exit 0 }
foreach ($x in $b) {
  "Battery         : $($x.Name)"
  "Status          : $($x.BatteryStatus)  Charge: $($x.EstimatedChargeRemaining)%"
}
$full = (Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity).FullChargedCapacity
$dsgn = (Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData).DesignedCapacity
if ($full -and $dsgn) {
  "Design capacity : $dsgn mWh"
  "Full-charge cap : $full mWh  (health: {0:N0}% of design)" -f (100 * $full / $dsgn)
} else { "Capacity/wear counters not exposed by this hardware." }
exit 0
PS,
        ],
        [
            'key' => 'diag_wu_status', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Windows Update status',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: update service state, last successful search/install times, count of pending updates visible to the Windows Update COM agent, and the 5 most recent installed updates.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
"wuauserv service : $((Get-Service wuauserv).Status)"
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results'
"Last detect      : $((Get-ItemProperty "$k\Detect").LastSuccessTime)"
"Last install     : $((Get-ItemProperty "$k\Install").LastSuccessTime)"
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $r = $s.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  "Pending software updates: $($r.Updates.Count)"
  foreach ($u in ($r.Updates | Select-Object -First 10)) { "  - $($u.Title)" }
} catch { "Pending-update search unavailable: $($_.Exception.Message)" }
"=== 5 most recent installed hotfixes ==="
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 | ForEach-Object { "{0}  {1}  {2:d}" -f $_.HotFixID, $_.Description, $_.InstalledOn }
exit 0
PS,
        ],
        [
            'key' => 'diag_installed_software', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Installed software list',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: installed programs (name, version, publisher, install date) from the machine-wide uninstall registry keys, both 64- and 32-bit views, sorted by name.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = Get-ItemProperty $paths |
  Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
  Sort-Object DisplayName -Unique
"Installed programs: $($apps.Count)"
foreach ($a in $apps) {
  "{0,-55} {1,-18} {2,-25} {3}" -f ([string]$a.DisplayName).Substring(0, [math]::Min(55, $a.DisplayName.Length)), $a.DisplayVersion, $a.Publisher, $a.InstallDate
}
exit 0
PS,
        ],
        [
            'key' => 'diag_startup_programs', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Startup programs list',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: programs launched at logon — machine and per-user Run keys plus Startup folders. Useful for slow-boot triage.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
"=== Machine Run keys ==="
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
  $p = Get-ItemProperty $k
  if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "  {0,-30} {1}" -f $_.Name, $_.Value } }
}
"=== Per-user Run keys (loaded hives) ==="
foreach ($sid in (Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.Name -match 'S-1-5-21' -and $_.Name -notmatch '_Classes' })) {
  $p = Get-ItemProperty "Registry::$($sid.Name)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
  if ($p) { "  [$($sid.PSChildName)]"; $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "    {0,-28} {1}" -f $_.Name, $_.Value } }
}
"=== Startup folders ==="
foreach ($d in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") {
  Get-ChildItem $d -File | ForEach-Object { "  $($_.FullName)" }
}
Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*' -File | ForEach-Object { "  $($_.FullName)" }
exit 0
PS,
        ],
        [
            'key' => 'diag_service_health', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Auto-start services not running',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: lists Automatic services that are currently stopped (excluding Trigger-Start and delayed-start-idle cases where possible). A quick "what silently died" check.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$stopped = Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and $_.DelayedAutoStart -ne $true }
if (-not $stopped) { "All non-delayed Automatic services are running."; exit 0 }
"Automatic services NOT running: $((@($stopped)).Count)"
foreach ($s in $stopped) { "  {0,-40} {1,-10} (exit code {2})" -f $s.Name, $s.State, $s.ExitCode }
exit 0
PS,
        ],
        [
            'key' => 'diag_boot_history', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Boot & shutdown history',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: the last 15 boot/shutdown events (event IDs 6005/6006/6008/41), flagging unexpected shutdowns and kernel-power events. Crash-loop and power-issue triage.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$ev = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=6005,6006,6008,41 } -MaxEvents 15
if (-not $ev) { "No boot/shutdown events found."; exit 0 }
$label = @{ 6005='BOOT (event log started)'; 6006='CLEAN SHUTDOWN'; 6008='UNEXPECTED SHUTDOWN'; 41='KERNEL-POWER (lost power / crashed)' }
foreach ($e in $ev) { "{0:u}  {1}" -f $e.TimeCreated, $label[[int]$e.Id] }
$bad = @($ev | Where-Object { $_.Id -in 6008, 41 }).Count
if ($bad) { "NOTE: $bad unexpected shutdown/kernel-power event(s) in this window." }
exit 0
PS,
        ],

        /* Diagnostics continuation: bounded, read-only health probes. */

        [
            'key' => 'diag_component_store_checkhealth', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Component store quick health check',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: runs the quick DISM /CheckHealth query synchronously and reports whether Windows has already marked the component store repairable. It does not scan, download, or repair anything.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$lines = @(& "$env:SystemRoot\System32\dism.exe" /Online /Cleanup-Image /CheckHealth /English 2>&1)
$code = $LASTEXITCODE
$lines | Select-Object -First 120
"DISM CheckHealth exit code: $code"
if ($code -eq 0 -or $code -eq 3010) { exit 0 }
'DISM CheckHealth could not complete successfully; no repair was attempted.'
exit 1
PS,
        ],
        [
            'key' => 'diag_time_sync_status', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Windows Time synchronization status',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: reports Windows Time service state, configured source, and current synchronization status. It never starts the service, changes time, or requests a resynchronization.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$svc = Get-Service -Name w32time
if (-not $svc) { 'Windows Time service is unavailable.'; exit 1 }
"Windows Time service: $($svc.Status) (startup: $($svc.StartType))"
'=== Configured time source ==='
& "$env:SystemRoot\System32\w32tm.exe" /query /source 2>&1 | Select-Object -First 10
$sourceCode = $LASTEXITCODE
'=== Synchronization status ==='
& "$env:SystemRoot\System32\w32tm.exe" /query /status 2>&1 | Select-Object -First 30
$statusCode = $LASTEXITCODE
if ($sourceCode -eq 0 -and $statusCode -eq 0) { exit 0 }
'Windows Time status could not be queried completely; no configuration was changed.'
exit 1
PS,
        ],
        [
            'key' => 'diag_system_drive_cleanup_due', 'category' => 'diagnostics',
            'name' => 'Check — System drive cleanup due', 'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Reports 1 when drive C: is critically low on space (under 5 GB free or over 95% used) and clearing old system temporary files would not be enough. Reports 0 only when the drive is not critically low. Schedule it hourly.',
            'body' => $cleanupReadings . "\n" . <<<'PS'
# 0 must mean only "not critically low". When old temporary files alone would be enough, report no reading.
if ($lowNow -and -not $due) {
  'Drive C: is critically low, but clearing old temporary files would be enough. No reading was reported.'
  exit 0
}
'MP-METRIC: custom_component_cleanup_due={0}' -f [int]$due
exit 0
PS,
        ],
        [
            'key' => 'diag_restart_overdue', 'category' => 'diagnostics',
            'name' => 'Check — Restart overdue', 'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Reports 0 when Windows has no restart pending. When a restart is pending, it reports whole days since boot, with a minimum of 1 even on the day of boot and a maximum of 9999. Schedule it hourly.',
            'body' => $restartReadings . "\n" . <<<'PS'
if ($pending[0] -or $pending[1]) { $days = [Math]::Max(1, $days) } else { $days = 0 }
'MP-METRIC: custom_restart_overdue_days={0}' -f $days
PS,
        ],
        [
            'key' => 'diag_print_jobs_stuck', 'category' => 'diagnostics',
            'name' => 'Check — Stuck print jobs',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Only reads the print queue. Counts jobs submitted more than 15 minutes ago that are in an error or deleting state, excluding paused, offline, out-of-paper jobs and jobs waiting for a person. Schedule it every 15 minutes. The built-in "Print jobs stuck" alert opens when the count is 1 or more on two checks in a row.',
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cutoff = (Get-Date).ToUniversalTime().AddMinutes(-15)
$count = 0
foreach ($job in (Get-CimInstance -ClassName Win32_PrintJob -Property TimeSubmitted,StatusMask)) {
  $mask = $job.StatusMask
  if ($null -eq $mask) { throw 'Print job status is unavailable.' }
  # Error (2) or Deleting (4), excluding Paused (1), Offline (32), PaperOut (64) and UserIntervention (1024).
  if ($null -ne $job.TimeSubmitted -and $job.TimeSubmitted.ToUniversalTime() -lt $cutoff -and ($mask -band 6) -ne 0 -and ($mask -band 1121) -eq 0) {
    $count += 1
  }
}
'MP-METRIC: custom_print_jobs_stuck={0}' -f [Math]::Min($count, 9999)
PS,
        ],
        [
            'key' => 'diag_print_subsystem_health', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Print subsystem health',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: reports Spooler state, a capped printer inventory, and aggregate print-job health. It never emits document or owner names and never changes printers or queued jobs.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$spooler = Get-Service -Name Spooler
if (-not $spooler) { 'Print Spooler service is unavailable.'; exit 1 }
"Print Spooler: $($spooler.Status) (startup: $($spooler.StartType))"

$printers = @(Get-CimInstance Win32_Printer -Property Name,DriverName,PortName,PrinterStatus,WorkOffline | Select-Object -First 31)
$printerLimit = [Math]::Min($printers.Count, 30)
"Printers shown: $printerLimit$(if ($printers.Count -gt 30) { ' (additional printers omitted)' } else { '' })"
$printers | Select-Object -First 30 | ForEach-Object {
  "  {0} | driver={1} | port={2} | status={3} | offline={4}" -f $_.Name, $_.DriverName, $_.PortName, $_.PrinterStatus, $_.WorkOffline
}

$jobs = @(Get-CimInstance Win32_PrintJob -Property JobStatus,Status,StatusMask | Select-Object -First 201)
$sample = @($jobs | Select-Object -First 200)
$flagged = @($sample | Where-Object {
  ($_.Status -and $_.Status -notin @('OK', 'Normal')) -or
  ($_.JobStatus -and $_.JobStatus -notmatch '^(Normal|Printing|Spooling)$')
}).Count
"Print jobs sampled: $($sample.Count)$(if ($jobs.Count -gt 200) { ' (additional jobs omitted)' } else { '' }); flagged states: $flagged"
if ($spooler.Status -eq 'Running' -and $flagged -eq 0) { exit 0 }
'Print subsystem needs review; this diagnostic changed nothing.'
exit 1
PS,
        ],
        [
            'key' => 'diag_wu_error_history', 'category' => 'diagnostics',
            'name' => 'Diagnostics — Windows Update error history (7 days)',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: shows at most 20 targeted Windows Update failure events from the last 7 days with bounded messages. It does not scan for, download, install, or retry updates.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$logName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
$log = Get-WinEvent -ListLog $logName
if (-not $log) { 'Windows Update operational event log is unavailable.'; exit 1 }
$events = @(Get-WinEvent -FilterHashtable @{
  LogName=$logName; Id=20,25,31,34; StartTime=(Get-Date).AddDays(-7)
} -MaxEvents 20)
if (-not $events) { 'No targeted Windows Update failure events found in the last 7 days.'; exit 0 }
"Windows Update failure events shown: $($events.Count) (maximum 20)"
foreach ($event in $events) {
  $message = ([string]$event.Message -replace '\s+', ' ').Trim()
  if ($message.Length -gt 240) { $message = $message.Substring(0, 240) + '...' }
  "{0:u}  id={1}  {2}" -f $event.TimeCreated, $event.Id, $message
}
exit 0
PS,
        ],

        /* Remediation & repair */

        [
            'key' => 'fix_restart_spooler', 'category' => 'remediation',
            'name' => 'Repair — Restart Print Spooler',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Restarts the Print Spooler service (jobs in the queue are preserved). The first fix for "can\'t print" tickets. Use "Clear print queue" instead if jobs are stuck.',
            'self_heal' => [
                'triggers' => [
                    ['rule_key' => 'svc_running:Spooler', 'metric_key' => 'svc_running', 'instance' => 'Spooler'],
                ],
                'cooldown_min' => 60, 'max_per_day' => 3,
                'verification_timeout_min' => 15,
                'circuit_failure_limit' => 3, 'circuit_window_min' => 360,
                'tenant_hourly_cap' => 10, 'eligible_seen_within_min' => 5,
            ],
            'body' => <<<'PS'
$ProgressPreference = 'SilentlyContinue'
$service = Get-Service -Name Spooler -ErrorAction Stop
$prestate = [ordered]@{ name = [string]$service.Name; status = [string]$service.Status; start_type = [string]$service.StartType }
if ($prestate.name -cne 'Spooler' -or $prestate.status -cnotin 'Stopped','StartPending','StopPending','Running','ContinuePending','PausePending','Paused' -or $prestate.start_type -cnotin 'Automatic','Manual','Disabled','Boot','System') {
  throw 'Print Spooler state is unavailable.'
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
Restart-Service Spooler -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
$st = (Get-Service Spooler).Status
"Print Spooler: $st"
if ($st -eq 'Running') { exit 0 } else { "Spooler did not reach Running."; exit 1 }
PS,
        ],
        [
            'key' => 'undo_start_spooler', 'category' => 'remediation',
            'name' => 'Undo — Start Print Spooler',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Only starts the Print Spooler service. Used when a failed repair left a previously running service stopped.',
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
try {
  $service = Get-Service -Name Spooler
  if ($service.Status -eq 'Running') { 'Print Spooler is already running.'; exit 0 }
  Start-Service -Name Spooler
  $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(30))
  'Print Spooler reached Running.'
  exit 0
} catch {
  'Print Spooler could not be confirmed running.'
  exit 1
}
PS,
        ],
        ...$serviceRepairs,
        ...$updateScripts,
        [
            'key'=>'diag_eventlog_system_services','category'=>'diagnostics','name'=>'Diagnostics — Check System service errors',
            'language'=>'powershell','risk_level'=>'low',
            'description'=>'Counts recent critical and error events and checks the current state of the listed Windows services.',
            'body'=>mp_catalog_eventlog_body(),
        ],
        [
            'key' => 'fix_ensure_bits_running', 'category' => 'remediation',
            'name' => 'Repair — Ensure BITS service is running',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Manual repair for a diagnosed transfer failure: starts BITS only when it is stopped, waits up to 30 seconds for Running, and makes no startup-type or transfer-queue changes. A stopped Manual BITS service while idle is normal and is not a self-healing signal.',
            // The case-only Disabled repair is a separate script. BITS normally returns to Stopped
            // between transfers, so svc_running=0 cannot distinguish healthy idle from a failure.
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
try {
  $service = Get-Service -Name BITS
  if ($service.Status -eq 'Running') { 'BITS is already running; no change needed.'; exit 0 }
  Start-Service -Name BITS
  $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(30))
  $service.Refresh()
  if ($service.Status -eq 'Running') { 'BITS started and reached Running.'; exit 0 }
  'BITS did not reach Running within 30 seconds.'
  exit 1
} catch {
  'BITS could not be started safely; no startup type or transfer jobs were changed.'
  exit 1
}
PS,
        ],
        [
            'key' => 'fix_ensure_wuauserv_running', 'category' => 'remediation',
            'name' => 'Repair — Ensure Windows Update service is running',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Manual repair for diagnosed Windows Update work that cannot start: starts Windows Update only when it is stopped, waits up to 30 seconds for Running, and makes no startup-type, cache, or update changes. A stopped Manual/Trigger Start service while idle is normal and is not a self-healing signal.',
            // The case-only Disabled repair is separate. Windows Update is Manual/Trigger Start and normally
            // stops while idle, so an always-running rule creates an alert/repair feedback loop.
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
try {
  $service = Get-Service -Name wuauserv
  if ($service.Status -eq 'Running') { 'Windows Update is already running; no change needed.'; exit 0 }
  Start-Service -Name wuauserv
  $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(30))
  $service.Refresh()
  if ($service.Status -eq 'Running') { 'Windows Update started and reached Running.'; exit 0 }
  'Windows Update did not reach Running within 30 seconds.'
  exit 1
} catch {
  'Windows Update could not be started safely; no startup type, cache, or update state was changed.'
  exit 1
}
PS,
        ],
        [
            'key' => 'fix_network_reset', 'category' => 'remediation',
            'name' => 'Repair — Network stack reset (release/renew + flush)',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Releases and renews DHCP on all adapters, flushes DNS, and re-registers DNS. Brief connectivity blip while the lease renews. (Winsock/IP-stack reset is deliberately excluded — it needs a reboot and is riskier.)',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
"Releasing DHCP leases..."; ipconfig /release | Out-Null
Start-Sleep -Seconds 2
"Renewing DHCP leases...";  ipconfig /renew  | Out-Null
Clear-DnsClientCache
Register-DnsClient
Start-Sleep -Seconds 3
$ok = Test-Connection 8.8.8.8 -Count 2 -Quiet
Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object {
  "{0}: {1} (gw {2})" -f $_.InterfaceAlias, ($_.IPv4Address.IPAddress -join ','), ($_.IPv4DefaultGateway.NextHop -join ',')
}
if ($ok) { "Network reset complete; internet REACHABLE."; exit 0 }
"Network reset complete but 8.8.8.8 is UNREACHABLE - investigate further."; exit 1
PS,
        ],
        [
            'key' => 'fix_sfc_scan', 'category' => 'remediation',
            'name' => 'Repair — System File Checker (SFC) scan',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Starts "sfc /scannow" DETACHED (it commonly runs 10–30 minutes, beyond the agent\'s 5-minute job window). Reports "started"; check results afterwards in the CBS log or the event log.',
            'body' => <<<'PS'
$log = "$env:SystemRoot\Temp\milepost-sfc.log"
$p = Start-Process -FilePath "$env:SystemRoot\System32\sfc.exe" -ArgumentList '/scannow' `
     -WindowStyle Hidden -RedirectStandardOutput $log -PassThru
if ($p) {
  "SFC /scannow STARTED (detached, PID $($p.Id))."
  "Typical duration 10-30 min. Results: $log and %WinDir%\Logs\CBS\CBS.log."
  exit 0
}
"Failed to start SFC."; exit 1
PS,
        ],
        [
            'key' => 'fix_dism_restorehealth', 'category' => 'remediation',
            'name' => 'Repair — DISM RestoreHealth (component store repair)',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Starts "DISM /Online /Cleanup-Image /RestoreHealth" DETACHED (often 15–45 minutes; may download repair source from Windows Update). Run when SFC reports unrepairable corruption; re-run SFC after it completes.',
            'body' => <<<'PS'
$log = "$env:SystemRoot\Temp\milepost-dism-restorehealth.log"
$p = Start-Process -FilePath dism.exe -ArgumentList '/Online','/Cleanup-Image','/RestoreHealth' `
     -WindowStyle Hidden -RedirectStandardOutput $log -PassThru
if ($p) {
  "DISM RestoreHealth STARTED (detached, PID $($p.Id))."
  "Typical duration 15-45 min. Output: $log and %WinDir%\Logs\DISM\dism.log."
  exit 0
}
"Failed to start DISM."; exit 1
PS,
        ],
        [
            'key' => 'fix_restart_wmi', 'category' => 'remediation',
            'name' => 'Repair — Restart WMI service',
            'language' => 'powershell', 'risk_level' => 'high',
            'description' => 'Restarts Windows Management Instrumentation (winmgmt) and the dependent services it takes down with it. Fixes broken monitoring/inventory on the device. HIGH impact: brief disruption to everything that queries WMI (including this agent\'s own inventory).',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$deps = (Get-Service winmgmt).DependentServices | Where-Object Status -eq 'Running'
"Dependent services that will restart: $(($deps.Name -join ', ') -replace '^$','(none)')"
Restart-Service winmgmt -Force
Start-Sleep -Seconds 3
foreach ($d in $deps) { Start-Service $d.Name }
Start-Sleep -Seconds 2
$st = (Get-Service winmgmt).Status
"winmgmt: $st"
foreach ($d in $deps) { "  {0,-30} {1}" -f $d.Name, (Get-Service $d.Name).Status }
if ($st -eq 'Running') { "WMI restarted."; exit 0 } else { "WMI did NOT reach Running."; exit 1 }
PS,
        ],
        [
            'key' => 'fix_reset_bits', 'category' => 'remediation',
            'name' => 'Repair — Clear stuck BITS transfer jobs',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Cancels every queued/errored BITS transfer job (they re-create on demand) and restarts the BITS service. Fixes stuck Windows Update / Defender-signature downloads.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$jobs = Get-BitsTransfer -AllUsers
"BITS jobs found: $((@($jobs)).Count)"
$jobs | ForEach-Object { "  [{0}] {1}" -f $_.JobState, $_.DisplayName; $_ | Remove-BitsTransfer }
Restart-Service bits -Force
Start-Sleep -Seconds 2
$st = (Get-Service bits).Status
"BITS service: $st"
if ($st -eq 'Running') { "BITS queue cleared and service restarted."; exit 0 }
"BITS did not reach Running."; exit 1
PS,
        ],
        [
            'key' => 'fix_reset_search_index', 'category' => 'remediation',
            'name' => 'Repair — Rebuild Windows Search index',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Stops Windows Search, flags the index for a full rebuild, and restarts the service. Search results are degraded while the index rebuilds in the background (can take hours on large drives).',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
Stop-Service WSearch -Force
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Search' -Name SetupCompletedSuccessfully -Value 0
Start-Service WSearch
Start-Sleep -Seconds 2
$st = (Get-Service WSearch).Status
"Windows Search: $st (index rebuild flagged; it rebuilds in the background)"
if ($st -eq 'Running') { exit 0 } else { "WSearch did not reach Running."; exit 1 }
PS,
        ],
        [
            'key' => 'fix_rebuild_icon_cache', 'category' => 'remediation',
            'name' => 'Repair — Rebuild icon & thumbnail cache',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Deletes the per-user icon/thumbnail cache databases and restarts Explorer for logged-on users (their desktop briefly flashes). Fixes blank/wrong icons. Caches rebuild automatically.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$n = 0
foreach ($u in (Get-ChildItem 'C:\Users' -Directory)) {
  $d = Join-Path $u.FullName 'AppData\Local\Microsoft\Windows\Explorer'
  if (Test-Path $d) {
    $f = Get-ChildItem $d -Filter '*cache*.db' -Force
    $n += (@($f)).Count
    $f | Remove-Item -Force
  }
}
"Cache database files removed: $n"
$exp = Get-Process explorer
if ($exp) { $exp | Stop-Process -Force; "Explorer restarted for logged-on user(s) - it relaunches automatically." }
else      { "No Explorer session running (no interactive user)." }
exit 0
PS,
        ],
        [
            'key' => 'fix_clear_teams_cache', 'category' => 'remediation',
            'name' => 'Repair — Clear Microsoft Teams cache',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Deletes the Teams (classic and new) local cache folders for every user profile. Fixes sign-in loops, stale avatars, and "couldn\'t load" errors. Users must sign in to Teams again; Teams should be closed for full effect.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
Get-Process ms-teams, Teams | Stop-Process -Force
$freed = 0L
$rel = 'AppData\Roaming\Microsoft\Teams',
       'AppData\Local\Packages\MSTeams_8wekyb3d8bbwe\LocalCache'
foreach ($u in (Get-ChildItem 'C:\Users' -Directory)) {
  foreach ($r in $rel) {
    $d = Join-Path $u.FullName $r
    if (Test-Path $d) {
      $freed += (Get-ChildItem $d -Recurse -Force -File | Measure-Object -Sum Length).Sum
      Remove-Item $d -Recurse -Force
    }
  }
}
"Teams caches cleared. Approximate space reclaimed: {0:N1} MB" -f ($freed / 1MB)
"Users will need to sign in to Teams again."
exit 0
PS,
        ],
        [
            'key' => 'fix_component_cleanup_low_disk', 'category' => 'remediation',
            'name' => 'Repair — Component store cleanup (system drive low)', 'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Runs Windows component store cleanup when old temporary files cannot relieve critically low space on C:. Removed Windows component versions cannot be restored.',
            'self_heal' => [
                'triggers' => [['rule_key'=>'custom_component_cleanup_due:C:', 'metric_key'=>'custom_component_cleanup_due', 'instance'=>'C:']],
                'cooldown_min' => 10080, 'max_per_day' => 1, 'verification_timeout_min' => 240,
                'circuit_failure_limit' => 2, 'circuit_window_min' => 1440,
                'tenant_hourly_cap' => 1, 'eligible_seen_within_min' => 5,
            ],
            'body' => $cleanupReadings . "\n" . <<<'PS'
$pending = foreach ($path in @(
  'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
  'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)) {
  $result = Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName EnumKey -Arguments @{hDefKey=[uint32]2147483650; sSubKeyName=$path} -ErrorAction Stop
  if ($result.ReturnValue -isnot [uint32] -or $result.ReturnValue -notin 0,2,3) { throw 'Restart indicators could not be read.' }
  $result.ReturnValue -eq 0
}
$mutex = $null
try {
  $msi = [Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$mutex)
  $workers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='TiWorker.exe' OR Name='dism.exe' OR Name='DismHost.exe'" -Property ProcessId -ErrorAction Stop)
  $busy = $msi -or $workers.Count -gt 0
} catch { $busy = $true }
finally { if ($null -ne $mutex) { $mutex.Dispose() } }
$prestate = [ordered]@{kind='component_cleanup'; free_bytes=$free; size_bytes=$size; candidate_bytes=$candidateBytes; restart_pending=($pending[0] -or $pending[1]); servicing_busy=$busy}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
if (-not $due) {
  'Not applicable: drive C: is not critically low, or clearing temporary files would be enough. Nothing was changed.'
  exit 1
}
if ($prestate.restart_pending) {
  'Deferred: Windows has a restart pending. Restart the computer first. Nothing was changed.'
  exit 1
}
if ($busy) {
  'Deferred: Windows is installing or servicing software. Nothing was changed.'
  exit 1
}
# PS 5.1 shell launch keeps the agent's output pipes out of the child. The five-minute cap kills only PowerShell.
# No redirected log in the user-writable Windows Temp directory.
try {
  $process = Start-Process -FilePath "$env:SystemRoot\System32\dism.exe" -ArgumentList '/Online','/Cleanup-Image','/StartComponentCleanup' -WindowStyle Hidden -PassThru
} catch {
  'Component store cleanup could not be started.'
  exit 1
}
if ($null -eq $process) { 'Component store cleanup could not be started.'; exit 1 }
try {
  if (-not $process.WaitForExit(150000)) {
    'Component store cleanup is still running. The scheduled check confirms the result.'
    exit 0
  }
  if ($process.ExitCode -in 0,3010) { 'Component store cleanup finished.'; exit 0 }
} catch {}
'Component store cleanup did not complete.'
exit 1
PS,
        ],
        [
            'key' => 'fix_restart_overdue', 'category' => 'remediation',
            'name' => 'Repair — Restart computer (restart overdue)', 'language' => 'powershell', 'risk_level' => 'high',
            'description' => 'This repair is unavailable. The update finishes the next time the computer is restarted.',
            'self_heal' => [
                'triggers' => [['rule_key' => 'custom_restart_overdue_days:Windows', 'metric_key' => 'custom_restart_overdue_days', 'instance' => 'Windows']],
                'cooldown_min' => 1440, 'max_per_day' => 1, 'verification_timeout_min' => 720,
                'circuit_failure_limit' => 2, 'circuit_window_min' => 1440,
                'tenant_hourly_cap' => 1, 'eligible_seen_within_min' => 5,
            ],
            'body' => $restartReadings . "\n" . <<<'PS'
try {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MilepostRestartSessions {
    [StructLayout(LayoutKind.Sequential)]
    public struct Session { public int Id; public IntPtr Station; public int State; }
    [DllImport("wtsapi32.dll", ExactSpelling=true, SetLastError=true)]
    private static extern bool WTSEnumerateSessionsW(IntPtr server, int reserved, int version, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll", ExactSpelling=true)]
    private static extern void WTSFreeMemory(IntPtr buffer);
    public static Session[] Read() {
        IntPtr buffer;
        int count;
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out buffer, out count))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            if (buffer == IntPtr.Zero || count < 1 || count > 65535) throw new InvalidOperationException();
            var rows = new Session[count];
            int size = Marshal.SizeOf(typeof(Session));
            for (int i = 0; i < count; i++)
                rows[i] = (Session)Marshal.PtrToStructure(IntPtr.Add(buffer, i * size), typeof(Session));
            return rows;
        } finally { WTSFreeMemory(buffer); }
    }
}
'@ -ErrorAction Stop
  $sessions = [MilepostRestartSessions]::Read()
  $locked = @{}
  foreach ($screen in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='LogonUI.exe'" -Property ProcessId,SessionId,ExecutablePath -ErrorAction Stop)) {
    if ($screen.ExecutablePath -ieq "$env:SystemRoot\System32\LogonUI.exe") {
      $owner = Invoke-CimMethod -InputObject $screen -MethodName GetOwnerSid -ErrorAction Stop
      if ($owner.ReturnValue -ne 0) { throw 'Screen owner is unknown.' }
      if ($owner.Sid -ceq 'S-1-5-18') { $locked[[int]$screen.SessionId] = $true }
    }
  }
  $active = 0
  foreach ($session in $sessions) {
    if ($session.Id -eq 0 -or $session.State -in 4,6) { continue }
    if ($session.State -notin 0,1) { throw 'Interactive session state is unknown.' }
    if (!$locked.ContainsKey($session.Id)) { $active++ }
  }
} catch { $active = -1 }
$mutex = $null
try {
  $msi = [Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$mutex)
  $workers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='TiWorker.exe'" -Property ProcessId -ErrorAction Stop)
  $busy = $msi -or $workers.Count -gt 0
} catch { $busy = $true }
finally { if ($null -ne $mutex) { $mutex.Dispose() } }
$prestate = [ordered]@{kind='restart_pending'; cbs_pending=$pending[0]; wu_pending=$pending[1]; uptime_days=$days; active_sessions=$active; installer_busy=$busy}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
if (!$pending[0] -and !$pending[1]) {
  'Not applicable: no restart is pending. Nothing was changed.'
  exit 1
}
if ($active -ne 0) {
  'Deferred: someone is using this computer. Nothing was changed.'
  exit 1
}
if ($busy) {
  'Deferred: Windows is installing software. Nothing was changed.'
  exit 1
}
try {
  $null = & "$env:SystemRoot\System32\shutdown.exe" /r /t 300 /d p:2:17 /c "Your IT provider is restarting this computer in 5 minutes to finish updates. Please save your work now." 2>&1
  if ($LASTEXITCODE -eq 0) { 'Restart scheduled in 5 minutes.'; exit 0 }
} catch {}
'Windows could not schedule the restart.'
exit 1
PS,
        ],
        [
            'key' => 'fix_restart_deferred', 'category' => 'remediation',
            'name' => 'Repair — Restart computer (60-second warning)',
            'language' => 'powershell', 'risk_level' => 'high',
            'description' => 'Schedules a restart in 60 seconds with an on-screen warning to any logged-on user. HIGH impact: unsaved work is lost when the restart fires. (The device page\'s Restart action is the normal path; this variant adds the visible countdown.)',
            'body' => <<<'PS'
shutdown.exe /r /t 60 /c "Your IT provider (8 West IT) is restarting this computer in 60 seconds for maintenance. Please save your work now."
if ($LASTEXITCODE -eq 0) { "Restart scheduled in 60 seconds with user warning."; exit 0 }
"Failed to schedule restart (exit $LASTEXITCODE). A restart may already be pending; 'shutdown /a' aborts it."
exit 1
PS,
        ],

        /* ══ Security & compliance ══════════════════════════════════════════════════════════════ */

        [
            'key' => 'sec_defender_status', 'category' => 'security',
            'name' => 'Security — Microsoft Defender status',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: Defender engine/signature versions and ages, real-time protection state, tamper protection, and last scan times. Flags stale signatures (>3 days) and disabled real-time protection.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$s = Get-MpComputerStatus
if (-not $s) { "Microsoft Defender status is unavailable (third-party AV registered, or the Defender service is disabled)."; exit 1 }
"Engine version      : $($s.AMEngineVersion)"
"Signatures          : $($s.AntivirusSignatureVersion) (updated $($s.AntivirusSignatureLastUpdated), age $($s.AntivirusSignatureAge)d)"
"Real-time protection: $($s.RealTimeProtectionEnabled)"
"Tamper protection   : $($s.IsTamperProtected)"
"Last quick scan     : $($s.QuickScanEndTime)"
"Last full scan      : $($s.FullScanEndTime)"
$bad = @()
if (-not $s.RealTimeProtectionEnabled) { $bad += 'real-time protection is OFF' }
if ($s.AntivirusSignatureAge -gt 3)    { $bad += "signatures are $($s.AntivirusSignatureAge) days old" }
if ($bad) { "ATTENTION: $($bad -join '; ')"; exit 1 }
"Defender posture looks healthy."
exit 0
PS,
        ],
        [
            'key' => 'sec_defender_quick_scan', 'category' => 'security',
            'name' => 'Security — Start Defender quick scan',
            'language' => 'powershell', 'risk_level' => 'medium',
            'description' => 'Starts a Microsoft Defender QUICK scan DETACHED (scans can exceed the agent\'s 5-minute job window). Reports "started"; results appear in Defender status / the event log. Some CPU impact while scanning.',
            'body' => <<<'PS'
$p = Start-Process -FilePath powershell.exe `
     -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-MpScan -ScanType QuickScan' `
     -WindowStyle Hidden -PassThru
if ($p) {
  "Defender quick scan STARTED (detached, PID $($p.Id))."
  "Check 'Security - Microsoft Defender status' afterwards for the scan end time."
  exit 0
}
"Failed to start the Defender scan."; exit 1
PS,
        ],
        [
            'key' => 'sec_defender_update_sigs', 'category' => 'security',
            'name' => 'Security — Update Defender signatures',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Forces a Microsoft Defender security-intelligence (signature) update now and reports the before/after version.',
            'self_heal' => [
                'triggers' => [
                    ['rule_key' => 'av_signature_age_days:Microsoft Defender Antivirus', 'metric_key' => 'av_signature_age_days', 'instance' => 'Microsoft Defender Antivirus'],
                ],
                'cooldown_min' => 720, 'max_per_day' => 1,
                'verification_timeout_min' => 390,
                'circuit_failure_limit' => 2, 'circuit_window_min' => 1440,
                'tenant_hourly_cap' => 10, 'eligible_seen_within_min' => 5,
            ],
            'body' => <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$status = Get-MpComputerStatus
if (-not $status.AntivirusEnabled -or -not $status.AMServiceEnabled) { throw 'Microsoft Defender is not the active antivirus service.' }
if ($status.AntivirusSignatureVersion -cnotmatch '\A[0-9.]{1,32}\z' -or $status.AMEngineVersion -cnotmatch '\A[0-9.]{1,32}\z' -or $null -eq $status.AntivirusSignatureAge -or $status.AntivirusSignatureAge -lt 0 -or $status.AntivirusSignatureAge -gt 4294967295) {
  throw 'Defender signature state is unavailable.'
}
$prestate = [ordered]@{
  signature_version = [string]$status.AntivirusSignatureVersion
  engine_version = [string]$status.AMEngineVersion
  signature_age_days = [int64]$status.AntivirusSignatureAge
}
'MP-PRESTATE-V1 {0}' -f ($prestate | ConvertTo-Json -Compress -ErrorAction Stop)
$before = $status.AntivirusSignatureVersion
"Signature version before: $before"
Update-MpSignature
$after = (Get-MpComputerStatus).AntivirusSignatureVersion
"Signature version after : $after"
if ($after) { exit 0 } else { throw 'Signature update did not complete.' }
PS,
        ],
        [
            'key' => 'sec_firewall_status', 'category' => 'security',
            'name' => 'Security — Windows Firewall status',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: per-profile (Domain/Private/Public) firewall enablement and default inbound/outbound actions. Flags any disabled profile. Changes nothing.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$off = @()
foreach ($p in Get-NetFirewallProfile) {
  "{0,-8} Enabled: {1,-5}  DefaultIn: {2,-6}  DefaultOut: {3}" -f $p.Name, $p.Enabled, $p.DefaultInboundAction, $p.DefaultOutboundAction
  if (-not $p.Enabled) { $off += $p.Name }
}
if ($off) { "ATTENTION: firewall DISABLED on profile(s): $($off -join ', ')"; exit 1 }
"Firewall enabled on all profiles."
exit 0
PS,
        ],
        [
            'key' => 'sec_bitlocker_status', 'category' => 'security',
            'name' => 'Security — BitLocker status',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: per-volume BitLocker protection state, encryption method and percentage, and key-protector types (never key material). Flags an unprotected OS volume.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$vols = Get-BitLockerVolume
if (-not $vols) { "BitLocker information unavailable (feature absent or access denied)."; exit 1 }
$osUnprotected = $false
foreach ($v in $vols) {
  $prot = ($v.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ', '
  "{0} [{1,-12}] {2,-12} {3,3}%  method: {4}  protectors: {5}" -f $v.MountPoint, $v.VolumeType, $v.ProtectionStatus, $v.EncryptionPercentage, $v.EncryptionMethod, ($prot -replace '^$','(none)')
  if ($v.VolumeType -eq 'OperatingSystem' -and $v.ProtectionStatus -ne 'On') { $osUnprotected = $true }
}
if ($osUnprotected) { "ATTENTION: the OS volume is NOT BitLocker-protected."; exit 1 }
exit 0
PS,
        ],
        [
            'key' => 'sec_local_admins', 'category' => 'security',
            'name' => 'Security — Local Administrators audit',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: members of the local Administrators group (name, type, source) and whether the built-in Administrator account is enabled. Changes nothing.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
"=== Local Administrators group ==="
$m = Get-LocalGroupMember -Group 'Administrators'
if ($m) { $m | ForEach-Object { "  {0,-45} {1,-8} ({2})" -f $_.Name, $_.ObjectClass, $_.PrincipalSource } }
else    { "  (unable to enumerate members)" }
"=== Built-in Administrator account ==="
$a = Get-LocalUser | Where-Object { $_.SID -like 'S-1-5-*-500' }
if ($a) { "  $($a.Name): Enabled=$($a.Enabled)  LastLogon=$($a.LastLogon)" }
exit 0
PS,
        ],
        [
            'key' => 'sec_stale_accounts', 'category' => 'security',
            'name' => 'Security — Stale local accounts report',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: enabled local user accounts that have never logged on or have not logged on in 90+ days, plus password-age information. Reports only — disables nothing.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$cut = (Get-Date).AddDays(-90)
$stale = @()
foreach ($u in (Get-LocalUser | Where-Object Enabled)) {
  $ll = $u.LastLogon
  $flag = (-not $ll) -or ($ll -lt $cut)
  "{0,-25} LastLogon: {1,-22} PasswordLastSet: {2,-22} {3}" -f $u.Name, ($(if ($ll) { $ll.ToString('u') } else { 'never' })), ($(if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString('u') } else { 'n/a' })), ($(if ($flag) { '<= STALE' } else { '' }))
  if ($flag) { $stale += $u.Name }
}
if ($stale) { ""; "Stale enabled account(s) (90d+): $($stale -join ', ')" } else { ""; "No stale enabled local accounts." }
exit 0
PS,
        ],
        [
            'key' => 'sec_usb_autorun_posture', 'category' => 'security',
            'name' => 'Security — USB storage & AutoRun posture',
            'language' => 'powershell', 'risk_level' => 'low',
            'description' => 'Read-only: whether USB mass storage is enabled, current AutoRun/AutoPlay policy, and recently seen USB storage devices from the registry. Reads only; changes no policy.',
            'body' => <<<'PS'
$ErrorActionPreference = 'SilentlyContinue'
$usbstor = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -Name Start).Start
"USB mass-storage driver : $(if ($usbstor -eq 4) { 'DISABLED by policy' } elseif ($usbstor -eq 3) { 'enabled (on demand)' } else { "start=$usbstor" })"
$nda = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun).NoDriveTypeAutoRun
"AutoRun policy          : $(if ($nda -eq 255) { 'AutoRun disabled on ALL drive types (255)' } elseif ($null -ne $nda) { "NoDriveTypeAutoRun=$nda" } else { 'no explicit policy (Windows default: disabled for removable)' })"
"=== USB storage devices previously connected ==="
$seen = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' | Select-Object -First 15
if ($seen) { foreach ($d in $seen) { "  $($d.PSChildName)" } } else { "  (none recorded)" }
exit 0
PS,
        ],
    ];
    $byKey = array_column($catalog, null, 'key');
    foreach (['mem', 'cpu'] as $metric) {
        $rule = 'baseline:'.$metric;
        $helper = $byKey[MP_DEVICE_WIDE_HELPERS[$metric]];
        $helper['key'] = MP_DEVICE_WIDE_HELPERS[$rule];
        $helper['name'] .= ' (unusual behaviour)';
        $helper['self_heal'] = [
            'triggers'=>[['rule_key'=>$rule,'metric_key'=>$metric,'instance'=>'']],
            'cooldown_min'=>720, 'max_per_day'=>1, 'verification_timeout_min'=>360,
            'circuit_failure_limit'=>2, 'circuit_window_min'=>1440, 'tenant_hourly_cap'=>5, 'eligible_seen_within_min'=>5,
        ];
        $catalog[] = $helper;
    }
    return $catalog;
}

/* ── Pure helpers (no I/O) ───────────────────────────────────────────────────────────────────────── */

/**
 * Strictly validate one optional code-defined self-heal profile. Presence is eligibility: there is no
 * separate boolean that could drift from the approved body. Exact trigger identity prevents a broad
 * substring rule from silently expanding the repair's scope.
 */
function mp_catalog_self_heal_profile_validate(array $profile): array
{
    $problems = [];
    $required = [
        'triggers', 'cooldown_min', 'max_per_day', 'verification_timeout_min',
        'circuit_failure_limit', 'circuit_window_min', 'tenant_hourly_cap',
        'eligible_seen_within_min',
    ];
    $actual = array_keys($profile);
    sort($actual, SORT_STRING);
    $expected = $required;
    sort($expected, SORT_STRING);
    if ($actual !== $expected) $problems[] = 'profile keys must match the approved schema exactly';

    $triggers = $profile['triggers'] ?? null;
    if (!is_array($triggers) || !array_is_list($triggers) || count($triggers) < 1 || count($triggers) > 4) {
        $problems[] = 'triggers must be a list containing 1-4 exact identities';
    } else {
        $seen = [];
        foreach ($triggers as $i => $trigger) {
            $where = "trigger #$i";
            if (!is_array($trigger) || array_is_list($trigger)) {
                $problems[] = "$where must be an object";
                continue;
            }
            $triggerKeys = array_keys($trigger);
            sort($triggerKeys, SORT_STRING);
            if ($triggerKeys !== ['instance', 'metric_key', 'rule_key']) {
                $problems[] = "$where keys must be rule_key, metric_key, instance exactly";
                continue;
            }
            $rule = $trigger['rule_key'];
            $metric = $trigger['metric_key'];
            $instance = $trigger['instance'];
            // The isolated historical catalog can still validate its instanced profiles.
            $deviceWide = false;
            if ($instance === '' && is_file(__DIR__ . '/self_healing.php')) {
                require_once __DIR__ . '/self_healing.php';
                $deviceWide = self_healing_v2_device_wide_trigger($rule, $metric, $instance);
            }
            if (!is_string($rule) || $rule === '' || strlen($rule) > 80
                || preg_match('/[\x00-\x1f\x7f]/', $rule)) {
                $problems[] = "$where rule_key must be 1-80 printable characters";
            }
            if (!is_string($metric) || !preg_match('/^[a-z][a-z0-9_.-]{0,39}$/D', $metric)) {
                $problems[] = "$where metric_key is invalid";
            }
            if (!is_string($instance) || ($instance === '' && !$deviceWide) || strlen($instance) > 64
                || preg_match('/[\x00-\x1f\x7f]/', $instance)) {
                $problems[] = "$where instance must be 1-64 printable characters";
            }
            if (!$deviceWide && is_string($rule) && is_string($metric) && is_string($instance)
                && !hash_equals($metric . ':' . $instance, $rule)) {
                $problems[] = "$where rule_key must exactly equal metric_key:instance";
            }
            if (is_string($rule)) {
                $folded = function_exists('mb_strtolower') ? mb_strtolower($rule, 'UTF-8') : strtolower($rule);
                if (isset($seen[$folded])) $problems[] = "$where duplicates an earlier rule_key";
                $seen[$folded] = true;
            }
        }
    }

    $bounds = [
        'cooldown_min' => [1, 10080],
        'max_per_day' => [1, 1000],
        'verification_timeout_min' => [1, 1440],
        'circuit_failure_limit' => [1, 20],
        // Stored in automation_v2_policies.circuit_window_min (SMALLINT + CHECK); keep the
        // catalogue authoring boundary identical to the runtime/schema boundary.
        'circuit_window_min' => [1, 1440],
        'tenant_hourly_cap' => [1, 1000],
        'eligible_seen_within_min' => [1, 60],
    ];
    foreach ($bounds as $field => [$min, $max]) {
        $value = $profile[$field] ?? null;
        if (!is_int($value) || $value < $min || $value > $max) {
            $problems[] = "$field must be an integer from $min to $max";
        }
    }
    if (is_int($profile['circuit_window_min'] ?? null)
        && is_int($profile['verification_timeout_min'] ?? null)
        && $profile['circuit_window_min'] < $profile['verification_timeout_min']) {
        $problems[] = 'circuit_window_min must cover verification_timeout_min';
    }
    return $problems;
}

/** Valid, code-defined profiles keyed by canonical catalog key. Invalid metadata fails closed. */
function mp_catalog_self_heal_profiles(): array
{
    $profiles = [];
    foreach (mp_builtin_script_catalog() as $entry) {
        if (!array_key_exists('self_heal', $entry) || !is_array($entry['self_heal'])) continue;
        if (mp_catalog_self_heal_profile_validate($entry['self_heal']) !== []) continue;
        $profiles[(string)$entry['key']] = $entry['self_heal'];
    }
    return $profiles;
}

/** Lookup a valid approved profile by its case-sensitive canonical catalog key. */
function mp_catalog_self_heal_profile(string $catalogKey): ?array
{
    $profiles = mp_catalog_self_heal_profiles();
    return $profiles[$catalogKey] ?? null;
}

/**
 * Resolve a profile for an imported script only when every execution/provenance field still matches the
 * canonical catalog entry. A renamed, hand-edited, AI-authored, or incorrectly reviewed row is ineligible.
 */
function mp_catalog_self_heal_profile_for_script(array $script): ?array
{
    $tenantId = $script['tenant_id'] ?? null;
    $catalogKey = $script['catalog_key'] ?? null;
    $catalogRevision = $script['catalog_revision'] ?? null;
    $catalogImportedAt = $script['catalog_imported_at'] ?? null;
    $communityPublicationId = $script['community_publication_id'] ?? null;
    $communityPublisherTenantId = $script['community_publisher_tenant_id'] ?? null;
    // Community publications are an independent supply-chain surface. They can never acquire a product
    // built-in repair profile, including a forged/partial tuple whose execution bytes resemble a built-in.
    if ($communityPublicationId !== null || $communityPublisherTenantId !== null
        || (is_string($catalogKey) && strncmp($catalogKey, 'community_', 10) === 0)) return null;
    if ((!is_int($tenantId) && !is_string($tenantId)) || (int)$tenantId <= 0
        || !is_string($catalogKey) || $catalogKey === ''
        || !is_string($catalogRevision) || preg_match('/^[0-9a-f]{64}$/D', $catalogRevision) !== 1
        || !mp_catalog_imported_at_valid($catalogImportedAt)) return null;

    foreach (mp_builtin_script_catalog() as $entry) {
        if (!isset($entry['self_heal']) || !is_array($entry['self_heal'])) continue;
        if ($catalogKey !== (string)$entry['key']) continue;
        foreach (['name', 'description', 'language', 'platform', 'body', 'risk_level', 'ai_review_status'] as $field) {
            if (!isset($script[$field]) || !is_string($script[$field])) return null;
        }
        if (!hash_equals(mp_catalog_revision($entry), $catalogRevision)) return null;
        if ($script['name'] !== (string)$entry['name']) return null;
        if ($script['description'] !== (string)$entry['description']) return null;
        if ($script['language'] !== (string)$entry['language']) return null;
        if ($script['platform'] !== (string)$entry['language']) return null;
        if ($script['risk_level'] !== (string)$entry['risk_level']) return null;
        if (mp_catalog_fingerprint($script) !== mp_catalog_fingerprint($entry)) return null;
        $generatedByAi = $script['generated_by_ai'] ?? null;
        if ($generatedByAi !== 0 && $generatedByAi !== '0') return null;
        if ($script['ai_review_status'] !== 'none') return null;
        $expectedReview = in_array($entry['risk_level'], ['medium', 'high'], true) ? 1 : 0;
        $reviewRequired = $script['review_required'] ?? null;
        if ($reviewRequired !== $expectedReview && $reviewRequired !== (string)$expectedReview) return null;
        if (mp_catalog_self_heal_profile_validate($entry['self_heal']) !== []) return null;
        return ['catalog_key' => $catalogKey, 'catalog_revision' => $catalogRevision,
                'catalog_name' => (string)$entry['name']]
            + $entry['self_heal'];
    }
    return null;
}

/**
 * Bind the stored policy and base limits to the exact current catalogue body and profile.
 * A whole-computer binding additionally checks its connection's schema.
 *
 * @return array{ok:bool,mode:string,reason:string,policy:?array,profile:?array}
 */
function mp_catalog_self_heal_contract(array $automation, array $script, ?PDO $pdo = null): array
{
    $policy = $automation['v2_policy'] ?? null;
    if ($policy === null) {
        return ['ok' => true, 'mode' => 'legacy', 'reason' => 'ok', 'policy' => null, 'profile' => null];
    }
    $fail = ['ok' => false, 'mode' => 'v2', 'reason' => 'malformed', 'policy' => null, 'profile' => null];
    if (!is_array($policy) || !function_exists('self_healing_v2_profile_bind')) return $fail;
    $automationTenant = $automation['tenant_id'] ?? null;
    $scriptTenant = $script['tenant_id'] ?? null;
    if ((!is_int($automationTenant) && !is_string($automationTenant))
        || (!is_int($scriptTenant) && !is_string($scriptTenant))
        || (int)$automationTenant <= 0 || (int)$scriptTenant !== (int)$automationTenant) return $fail;
    $profile = mp_catalog_self_heal_profile_for_script($script);
    if (!is_array($profile)) return $fail;
    $bound = self_healing_v2_profile_bind(
        (int)($automation['id'] ?? 0),
        $profile,
        (string)($policy['match_rule_key'] ?? ''),
        $pdo
    );
    if (($bound['reason_code'] ?? '') === 'device_wide_unavailable') return ['reason'=>'device_wide_unavailable'] + $fail;
    if (empty($bound['ok']) || !is_array($bound['policy'] ?? null)) return $fail;
    $approved = $bound['policy'];
    foreach (['automation_id', 'match_rule_key', 'match_metric_key', 'match_instance',
              'verification_timeout_min', 'circuit_failure_limit', 'circuit_window_min',
              'tenant_hourly_cap', 'eligible_seen_within_min'] as $field) {
        if (($policy[$field] ?? null) !== ($approved[$field] ?? null)) return $fail;
    }
    if (!hash_equals((string)$approved['match_rule_key'], (string)($automation['match_rule'] ?? ''))
        || (int)($automation['cooldown_min'] ?? -1) !== (int)($profile['cooldown_min'] ?? -2)
        || (int)($automation['max_per_day'] ?? -1) !== (int)($profile['max_per_day'] ?? -2)) return $fail;
    return ['ok' => true, 'mode' => 'v2', 'reason' => 'ok', 'policy' => $approved, 'profile' => $profile];
}

/**
 * Validate the whole catalog. Returns a list of human-readable problems; [] means valid. Enforced by the
 * hermetic test AND at page load (fail loudly rather than import a malformed entry).
 */
function mp_catalog_validate(array $catalog): array
{
    $problems = [];
    $keys = []; $names = [];
    $cats = array_keys(mp_catalog_categories());
    foreach ($catalog as $i => $e) {
        $where = "entry #$i (" . (string)($e['key'] ?? '?') . ')';
        $fieldInvalid = false;
        foreach (['key', 'category', 'name', 'language', 'risk_level', 'description', 'body'] as $f) {
            if (!isset($e[$f]) || !is_string($e[$f]) || trim($e[$f]) === '') {
                $problems[] = "$where: missing/empty '$f'";
                $fieldInvalid = true;
            }
        }
        if ($fieldInvalid) continue;   // field-level problems make the rest unreliable for this entry
        if (!preg_match('/^[a-z0-9_]{3,64}$/D', $e['key']))           $problems[] = "$where: key must be lowercase [a-z0-9_], 3-64 chars";
        if (preg_match('/^[0-9a-f]{64}$/D', $e['key']) === 1)         $problems[] = "$where: 64-hex keys are reserved for community publications";
        if (!in_array($e['category'], $cats, true))                   $problems[] = "$where: unknown category '{$e['category']}'";
        if (!in_array($e['language'], ['powershell', 'cmd'], true))   $problems[] = "$where: language must be powershell|cmd";
        if (array_key_exists('platform', $e) && $e['platform'] !== $e['language']) $problems[] = "$where: platform must match language";
        if (!in_array($e['risk_level'], ['low', 'medium', 'high'], true)) $problems[] = "$where: risk_level must be low|medium|high";
        // Character-count limits mirror the scripts table columns. mb_strlen when available (CI +
        // production have mbstring); byte-length strlen otherwise — strictly more conservative.
        $len = static fn(string $s): int => function_exists('mb_strlen') ? mb_strlen($s) : strlen($s);
        if ($len($e['name']) > 160)                                   $problems[] = "$where: name exceeds 160 chars";
        if ($len($e['description']) > 500)                            $problems[] = "$where: description exceeds 500 chars";
        $fold = static fn(string $s): string => function_exists('mb_strtolower') ? mb_strtolower($s, 'UTF-8') : strtolower($s);
        $keyIdentity = $fold($e['key']);
        $nameIdentity = $fold($e['name']);
        if (isset($keys[$keyIdentity]))                                $problems[] = "$where: duplicate key (case-insensitive)";
        if (isset($names[$nameIdentity]))                              $problems[] = "$where: duplicate name (case-insensitive)";
        $keys[$keyIdentity] = true; $names[$nameIdentity] = true;
        if (array_key_exists('self_heal', $e)) {
            if (!is_array($e['self_heal'])) {
                $problems[] = "$where: self_heal must be an array when present";
            } else {
                foreach (mp_catalog_self_heal_profile_validate($e['self_heal']) as $problem) {
                    $problems[] = "$where: self_heal $problem";
                }
            }
        }
    }
    return $problems;
}

/** Canonical source revision for a built-in catalog entry (distinct from execution approval fingerprints). */
function mp_catalog_revision(array $entry): string
{
    $normalize = static function ($value) use (&$normalize) {
        if (is_string($value)) return str_replace(["\r\n", "\r"], "\n", $value);
        if (!is_array($value)) return $value;
        if (array_is_list($value)) return array_map($normalize, $value);
        ksort($value, SORT_STRING);
        foreach ($value as $key => $item) $value[$key] = $normalize($item);
        return $value;
    };
    $risk = (string)($entry['risk_level'] ?? '');
    $material = [
        'key' => (string)($entry['key'] ?? ''),
        'category' => (string)($entry['category'] ?? ''),
        'name' => (string)($entry['name'] ?? ''),
        'description' => (string)($entry['description'] ?? ''),
        'language' => (string)($entry['language'] ?? ''),
        'platform' => (string)($entry['language'] ?? ''),
        'risk_level' => $risk,
        'generated_by_ai' => 0,
        'ai_review_status' => 'none',
        'review_required' => in_array($risk, ['medium', 'high'], true) ? 1 : 0,
        'body' => (string)($entry['body'] ?? ''),
        'self_heal' => $entry['self_heal'] ?? null,
    ];
    $encoded = json_encode($normalize($material), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    return hash('sha256', "mp-catalog-revision-v1\n" . (is_string($encoded) ? $encoded : 'invalid'));
}

/** PDO/MySQL UTC DATETIME wire value used only as provenance-presence evidence, never hash material. */
function mp_catalog_imported_at_valid($value): bool
{
    if (!is_string($value)
        || preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $value) !== 1) return false;
    $parsed = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $value, new DateTimeZone('UTC'));
    $errors = DateTimeImmutable::getLastErrors();
    return $parsed instanceof DateTimeImmutable
        && ($errors === false || ((int)$errors['warning_count'] === 0 && (int)$errors['error_count'] === 0))
        && $parsed->format('Y-m-d H:i:s') === $value;
}

/**
 * Canonical fingerprint of an entry's MATERIAL fields (name, language, body — the fields that change what
 * would run). Line endings are normalized so a CRLF checkout doesn't read as drift. Same construction style
 * as the Phase 4A.4 fingerprints: versioned prefix + newline-joined fields, SHA-256 hex.
 */
function mp_catalog_fingerprint(array $entry): string
{
    $norm = static fn(string $s): string => str_replace("\r\n", "\n", $s);
    return hash('sha256', "mp-catalog-v1\n" . $norm((string)($entry['name'] ?? '')) . "\n"
        . (string)($entry['language'] ?? '') . "\n" . $norm((string)($entry['body'] ?? '')));
}

/** Exact copied-field comparison; provenance is checked separately by mp_catalog_entry_status(). */
function mp_catalog_row_matches_entry(array $entry, array $row): bool
{
    foreach (['name', 'description', 'language', 'platform', 'body', 'risk_level', 'ai_review_status'] as $field) {
        if (!array_key_exists($field, $row) || !is_string($row[$field])) return false;
    }
    $expectedReview = in_array((string)($entry['risk_level'] ?? ''), ['medium', 'high'], true) ? 1 : 0;
    $generatedByAi = $row['generated_by_ai'] ?? null;
    $reviewRequired = $row['review_required'] ?? null;
    return $row['name'] === (string)($entry['name'] ?? '')
        && $row['description'] === (string)($entry['description'] ?? '')
        && $row['language'] === (string)($entry['language'] ?? '')
        && $row['platform'] === (string)($entry['language'] ?? '')
        && $row['risk_level'] === (string)($entry['risk_level'] ?? '')
        && $row['ai_review_status'] === 'none'
        && ($generatedByAi === 0 || $generatedByAi === '0')
        && ($reviewRequired === $expectedReview || $reviewRequired === (string)$expectedReview)
        && mp_catalog_fingerprint($row) === mp_catalog_fingerprint($entry);
}

/**
 * PURE import status of one entry against the selected owned library row (null = none).
 *   'not_imported' — no library row with this name.
 *   'up_to_date'   — a provenance-linked row matches the current catalog revision and copied fields.
 *   'differs'      — a linked row is on an older revision or was edited after import.
 *                    Importing OVERWRITES the row with the catalog version (the UI says so).
 *   'legacy_exact' — an exact tenant-owned pre-provenance row may be explicitly linked without changing
 *                    bytes or local version; there is deliberately no automatic backfill.
 *   'conflict_ai'  — a row with this name exists but is AI-generated. Import REFUSES to overwrite it:
 *                    an AI-authored script must never be silently replaced (or its review status masked)
 *                    by a catalog import. Rename one of the two first.
 */
function mp_catalog_entry_status(array $entry, ?array $row): string
{
    if ($row === null) return 'not_imported';
    if (!empty($row['generated_by_ai'])) return 'conflict_ai';
    $key = $row['catalog_key'] ?? null;
    $revision = $row['catalog_revision'] ?? null;
    $importedAt = $row['catalog_imported_at'] ?? null;
    $hasAnyProvenance = $key !== null || $revision !== null || $importedAt !== null;
    $hasFullProvenance = is_string($key) && $key !== ''
        && is_string($revision) && preg_match('/^[0-9a-f]{64}$/D', $revision) === 1
        && mp_catalog_imported_at_valid($importedAt);
    if ($hasAnyProvenance && !$hasFullProvenance) return 'conflict_provenance';
    if ($hasFullProvenance) {
        if (!hash_equals((string)$entry['key'], $key)) return 'conflict_provenance';
        return hash_equals(mp_catalog_revision($entry), $revision)
            && mp_catalog_row_matches_entry($entry, $row) ? 'up_to_date' : 'differs';
    }
    return mp_catalog_row_matches_entry($entry, $row) ? 'legacy_exact' : 'conflict_name';
}

/**
 * PURE target index for copy-on-import.
 *
 * Catalog/library reads deliberately include product-shipped rows (`tenant_id IS NULL`) as well as
 * the current tenant's private rows. Canonical import bytes come from the reviewed code catalog; a
 * shared database row is never an update target. This helper therefore returns only rows owned by
 * $tenantId. The compatibility helper below returns those rows keyed by name; the primary index also
 * keys them by stable catalog identity. Foreign rows are ignored defensively even though the production
 * query never requests them.
 *
 * @param iterable<array<string,mixed>> $rows
 * @return array<string,array<string,mixed>>
 */
function mp_catalog_owned_rows_by_name(iterable $rows, int $tenantId): array
{
    return mp_catalog_owned_rows_index($rows, $tenantId)['by_name'];
}

/** Tenant-owned import targets indexed independently by stable catalog key and current local name. */
function mp_catalog_owned_rows_index(iterable $rows, int $tenantId): array
{
    $owned = ['by_key' => [], 'by_name' => []];
    if ($tenantId <= 0) return $owned;
    foreach ($rows as $row) {
        if (!is_array($row) || !array_key_exists('tenant_id', $row) || $row['tenant_id'] === null
            || (int)$row['tenant_id'] !== $tenantId) continue;
        $name = (string)($row['name'] ?? '');
        if ($name !== '') $owned['by_name'][$name] = $row;
        $key = $row['catalog_key'] ?? null;
        if (is_string($key) && $key !== '') $owned['by_key'][$key] = $row;
    }
    return $owned;
}

/** Resolve one catalog entry against both owned indexes, including the two-row ambiguity case. */
function mp_catalog_entry_resolution(array $entry, array $existingByKey, array $existingByName): array
{
    $key = (string)($entry['key'] ?? '');
    $name = (string)($entry['name'] ?? '');
    $keyRow = $existingByKey[$key] ?? null;
    $nameRow = $existingByName[$name] ?? null;
    if (is_array($keyRow) && is_array($nameRow)
        && (int)($keyRow['id'] ?? 0) !== (int)($nameRow['id'] ?? 0)) {
        return ['status' => 'conflict_provenance', 'row' => null];
    }
    $row = is_array($keyRow) ? $keyRow : (is_array($nameRow) ? $nameRow : null);
    return ['status' => mp_catalog_entry_status($entry, $row), 'row' => $row];
}

/**
 * PURE import plan for the selected keys. $existingIndex is the result of
 * mp_catalog_owned_rows_index(); the historical name=>row shape is accepted as an unlinked legacy index.
 * Stable key wins over mutable name. Exact unlinked legacy rows are explicit claim operations; differing
 * or already-provenanced same-name rows are conflicts and are never silently adopted.
 */
function mp_catalog_import_plan(array $catalog, array $selectedKeys, array $existingIndex): array
{
    $byKey = [];
    foreach ($catalog as $e) $byKey[(string)$e['key']] = $e;
    if (isset($existingIndex['by_key'], $existingIndex['by_name'])
        && is_array($existingIndex['by_key']) && is_array($existingIndex['by_name'])) {
        $existingByKey = $existingIndex['by_key'];
        $existingByName = $existingIndex['by_name'];
    } else {
        $existingByName = $existingIndex;
        $existingByKey = [];
        foreach ($existingByName as $row) {
            $key = is_array($row) ? ($row['catalog_key'] ?? null) : null;
            if (is_string($key) && $key !== '') $existingByKey[$key] = $row;
        }
    }
    $plan = ['create' => [], 'update' => [], 'claim' => [], 'verify' => [], 'skip' => []];
    foreach (array_values(array_unique(array_map('strval', $selectedKeys))) as $k) {
        if (!isset($byKey[$k])) { $plan['skip'][] = [$k, 'unknown_key']; continue; }
        $e = $byKey[$k];
        $resolution = mp_catalog_entry_resolution($e, $existingByKey, $existingByName);
        $row = $resolution['row'];
        if ($resolution['status'] === 'conflict_provenance' && $row === null) {
            // An operator must resolve the local naming conflict explicitly; no tenant-owned row
            // is silently overwritten or adopted, and UI rendering uses this same resolution.
            $plan['skip'][] = [$k, 'conflict_provenance'];
            continue;
        }
        switch ($resolution['status']) {
            case 'not_imported': $plan['create'][] = $e; break;
            case 'differs':      $plan['update'][] = [$e, (int)$row['id'], (int)($row['version'] ?? 0)]; break;
            case 'legacy_exact': $plan['claim'][]  = [$e, (int)$row['id'], (int)($row['version'] ?? 0)]; break;
            case 'up_to_date':
                // Preserve the idempotent user-facing skip, but re-check and lock the row inside
                // the transaction so a concurrent edit cannot be reported as current evidence.
                $plan['verify'][] = [$e, (int)$row['id'], (int)($row['version'] ?? 0)];
                $plan['skip'][] = [$k, 'up_to_date'];
                break;
            case 'conflict_ai':  $plan['skip'][]   = [$k, 'conflict_ai']; break;
            case 'conflict_name': $plan['skip'][]  = [$k, 'conflict_name']; break;
            case 'conflict_provenance': $plan['skip'][] = [$k, 'conflict_provenance']; break;
        }
    }
    return $plan;
}

/* ── The one DB function ─────────────────────────────────────────────────────────────────────────── */

/**
 * Execute an import plan against the `scripts` table. Takes the PDO explicitly so the hermetic test can
 * run it against a throwaway in-memory database. Writes ONLY to `scripts`; never touches
 * script_schedules / automations / jobs, and there is no is_enabled anywhere near this path.
 *
 * Create: a plain human-authored library row — generated_by_ai=0, ai_review_status='none',
 * review_required=1 only for medium/high risk (matching the standing review policy), created_by=$uid.
 * Update: overwrites one provenance-linked copy's material + descriptive fields and risk, bumps
 * version, and re-asserts the human-authored provenance. Claim: stamps provenance onto an exact
 * tenant-owned legacy copy without changing its bytes or local version. Verify: locks an unchanged
 * linked row and re-proves it is still current before an idempotent import may report success.
 *
 * Returns ['ok'=>bool, 'created'=>int, 'updated'=>int, 'claimed'=>int, 'skipped'=>array, 'error'=>?string]. Any SQL
 * failure aborts with a GENERIC error — never a driver message.
 *
 * $tenantId stamps created rows (R2): an imported catalog script becomes the importing tenant's own
 * private library row — the same copy-on-import rule the community library will use. Passed in by the
 * caller (which computes tenant_require()) so this file keeps its no-require, no-database property.
 */
function mp_catalog_import(PDO $pdo, array $plan, int $uid, int $tenantId): array
{
    $created = 0; $updated = 0; $claimed = 0;
    $ownsTransaction = false;
    try {
        if ($pdo->inTransaction()) {
            throw new RuntimeException('catalog import requires its own transaction');
        }
        if (!$pdo->beginTransaction()) throw new RuntimeException('catalog import transaction did not start');
        $ownsTransaction = true;
        $result = mp_catalog_import_locked($pdo, $plan, $uid, $tenantId);
        if (!$pdo->commit()) throw new RuntimeException('catalog import transaction did not commit');
        return $result;
    } catch (TenantScopeMissing|TenantNotScoped $e) {
        if ($ownsTransaction && $pdo->inTransaction()) $pdo->rollBack();
        // NEVER swallowed. A tenancy refusal is not an import failure: reported as "Import failed."
        // it tells the operator the DATABASE rejected the write, when nothing was ever asked of the
        // database — and the honest 42S22 branch below would then point them at a production
        // migration they do not need. Let it escape: fail closed, loudly, where it can be seen.
        throw $e;
    } catch (Throwable $e) {
        if ($ownsTransaction && $pdo->inTransaction()) $pdo->rollBack();
        // The batch is atomic, so rolled-back intent is never reported as a persisted create/update.
        $created = 0; $updated = 0; $claimed = 0;
        // Server-side detail goes to the private PHP log ONLY (bounded; never surfaced to the UI).
        $code = $e instanceof PDOException ? (string)$e->getCode() : '';
        error_log('[milepost] script catalog import failed (SQLSTATE ' . $code . '): '
            . substr((string)$e->getMessage(), 0, 300));
        // Typed, honest UI messages for the two diagnosable classes — never a driver message.
        // 42S22/42S02 = unknown column / table: the live scripts table predates the 2026-07-04
        // script-metadata migration (platform/risk_level/generated_by_ai/ai_review_status/
        // review_required), which the import INSERT requires. The read path tolerates that schema
        // (everything shows "Not imported"), so this is the first write that trips over it.
        $error = 'Import failed.';
        if ($code === '42S22' || $code === '42S02') {
            $error = 'Import failed: the script library database schema is missing required metadata or '
                . 'catalog-provenance columns. The 2026-07-04 script-metadata migration and the '
                . '2026-08-21 catalog-provenance migration must be applied through the '
                . 'protected, approval-gated mechanism before catalog import can work — importing is '
                . 'refused rather than degraded, so no script is ever saved without its risk metadata.';
        } elseif ($code === '23000') {
            $error = 'Import failed: a library script with one of these names already exists in a way '
                . 'that conflicts with the import. Rename the existing script, then retry.';
        }
        return ['ok' => false, 'created' => $created, 'updated' => $updated, 'claimed' => $claimed,
            'skipped' => $plan['skip'] ?? [], 'error' => $error];
    }
}

/** Apply the page's plan atomically with the caller's other writes. Errors reach the transaction owner. */
function mp_catalog_import_locked(PDO $pdo, array $plan, ?int $uid, int $tenantId): array
{
    if (!$pdo->inTransaction()) throw new LogicException('Catalog import needs an open transaction');
    $created = 0; $updated = 0; $claimed = 0;
    $verify = tenant_prepare($pdo, "SELECT * FROM scripts WHERE id=? AND tenant_id=? AND version=? AND catalog_key=? FOR UPDATE");
    $ins = tenant_prepare($pdo, "INSERT INTO scripts (tenant_id, name, description, language, platform, body, risk_level, generated_by_ai, ai_review_status, review_required, catalog_key, catalog_revision, catalog_imported_at, created_by) VALUES (?,?,?,?,?,?,?,0,'none',?,?,?,CURRENT_TIMESTAMP,?)");
    $upd = tenant_prepare($pdo, "UPDATE scripts SET name=?, description=?, language=?, platform=?, body=?, risk_level=?, generated_by_ai=0, ai_review_status='none', review_required=?, catalog_revision=?, catalog_imported_at=CURRENT_TIMESTAMP, version=version+1 WHERE id=? AND tenant_id=? AND version=? AND catalog_key=? AND generated_by_ai=0");
    $claim = tenant_prepare($pdo, "UPDATE scripts SET catalog_key=?, catalog_revision=?, catalog_imported_at=CURRENT_TIMESTAMP WHERE id=? AND tenant_id=? AND version=? AND catalog_key IS NULL AND catalog_revision IS NULL AND catalog_imported_at IS NULL AND name=? AND description=? AND language=? AND platform=? AND body=? AND risk_level=? AND generated_by_ai=0 AND ai_review_status='none' AND review_required=?");
    foreach ($plan['verify'] ?? [] as [$e, $rowId, $expectedVersion]) {
        $verify->execute([(int)$rowId, $tenantId, (int)$expectedVersion, $e['key']]);
        $current = $verify->fetch();
        if (!is_array($current) || mp_catalog_entry_status($e, $current) !== 'up_to_date') {
            throw new RuntimeException('catalog import verification did not match one current owned row');
        }
    }
    foreach ($plan['create'] ?? [] as $e) {
        $reviewReq = in_array($e['risk_level'], ['medium', 'high'], true) ? 1 : 0;
        $ins->execute([$tenantId, $e['name'], $e['description'], $e['language'], $e['language'], $e['body'],
            $e['risk_level'], $reviewReq, $e['key'], mp_catalog_revision($e), $uid]);
        if ($ins->rowCount() !== 1) throw new RuntimeException('catalog import create did not affect one row');
        $created++;
    }
    foreach ($plan['update'] ?? [] as [$e, $rowId, $expectedVersion]) {
        $reviewReq = in_array($e['risk_level'], ['medium', 'high'], true) ? 1 : 0;
        $upd->execute([$e['name'], $e['description'], $e['language'], $e['language'], $e['body'],
            $e['risk_level'], $reviewReq, mp_catalog_revision($e), (int)$rowId, $tenantId,
            (int)$expectedVersion, $e['key']]);
        if ($upd->rowCount() !== 1) throw new RuntimeException('catalog import update did not affect one owned row');
        $updated++;
    }
    foreach ($plan['claim'] ?? [] as [$e, $rowId, $expectedVersion]) {
        $reviewReq = in_array($e['risk_level'], ['medium', 'high'], true) ? 1 : 0;
        $claim->execute([$e['key'], mp_catalog_revision($e), (int)$rowId, $tenantId,
            (int)$expectedVersion, $e['name'], $e['description'], $e['language'], $e['language'],
            $e['body'], $e['risk_level'], $reviewReq]);
        if ($claim->rowCount() !== 1) throw new RuntimeException('catalog import provenance claim did not affect one exact owned row');
        $claimed++;
    }
    return ['ok' => true, 'created' => $created, 'updated' => $updated, 'claimed' => $claimed,
        'skipped' => $plan['skip'] ?? [], 'error' => null];
}


const MP_PRINT_CHECK_MAX_INTERVAL_MIN = 15;

/**
 * PURE: the RECOMMENDED schedule for a catalog entry — the pre-fill for the guided schedule form
 * (UX sweep 2026-07-29: "how often needs to be preloaded with the recommended settings"). Only ever a
 * recommendation: it never saves, schedules, or enables anything by itself. Remediation entries get NO
 * hint on purpose — a repair runs when it is needed (event-driven), not on a timer.
 */
function mp_catalog_schedule_hint(string $category, string $key): ?array
{
    $specific = [
        'diag_print_jobs_stuck'   => ['recurrence' => 'interval', 'interval_min' => MP_PRINT_CHECK_MAX_INTERVAL_MIN],
        'diag_restart_overdue'    => ['recurrence' => 'interval', 'interval_min' => 60],
        'diag_system_drive_cleanup_due' => ['recurrence' => 'interval', 'interval_min' => 60],
        'diag_pending_reboot'     => ['recurrence' => 'interval', 'interval_min' => 60],
        'sec_defender_quick_scan' => ['recurrence' => 'daily', 'at' => '03:30'],
    ];
    if (isset($specific[$key])) return $specific[$key];
    switch ($category) {
        case 'maintenance': return ['recurrence' => 'weekly', 'dow' => 0, 'at' => '03:00'];   // Sunday 03:00 UTC
        case 'diagnostics': return ['recurrence' => 'daily', 'at' => '12:00'];                // morning digest
        case 'security':    return ['recurrence' => 'weekly', 'dow' => 1, 'at' => '12:00'];   // Monday midday UTC
        default:            return null;                                                       // remediation: when needed
    }
}

/** PURE: the hint for a LIBRARY script, matched by its exact name against the catalog, or null. */
function mp_catalog_schedule_hint_for(string $scriptName): ?array
{
    foreach (mp_builtin_script_catalog() as $e) {
        if ((string)$e['name'] === $scriptName) return mp_catalog_schedule_hint((string)$e['category'], (string)$e['key']);
    }
    return null;
}


/** PURE: true only for canonical entries with a valid, exact-trigger self-heal profile. */
function mp_catalog_automation_recommended_for(string $scriptName): bool
{
    foreach (mp_builtin_script_catalog() as $e) {
        if ((string)$e['name'] === $scriptName) {
            return mp_catalog_self_heal_profile((string)$e['key']) !== null;
        }
    }
    return false;
}
