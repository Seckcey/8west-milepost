<?php
declare(strict_types=1);
/**
 * The four fixed scripts our own Agent runs around a change at Bitdefender, and how their answers are read.
 *
 * Nobody can edit them: each is one constant, and only the name of the file to delete is put in, as base64. They are
 * Windows PowerShell 5.1 and use .NET directly, so no module is loaded and nothing but the answer is printed. An
 * answer is exit code 0 and one flat JSON object in ASCII. Everything else counts as no answer.
 */
require_once __DIR__ . '/file_transfer.php';

const MP_BD_LOG_FOLDER = 'C:\Program Files\8 West IT\BitdefenderLogs';

/** What a script may say instead of an answer. */
const MP_BD_AGENT_REFUSALS = ['folder_link', 'folder_rights', 'folder_missing', 'folder_in_use', 'no_file', 'file_busy', 'name_refused', 'not_a_file', 'unreadable'];

/** Shared by all: how an answer or a refusal is written. */
const MP_BD_AGENT_PS_ANSWER = <<<'PS'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Write-Answer([string]$facts) { [Console]::Out.WriteLine('{"v":1,"ok":true,' + $facts + '}') }
function Stop-Work([string]$reason) { throw [InvalidOperationException]::new('mp:' + $reason) }
function Write-Refusal($problem) {
  $reason = 'unreadable'
  if ($problem.Exception.Message -cmatch '\Amp:([a-z_]+)\z') { $reason = $Matches[1] }
  [Console]::Out.WriteLine('{"v":1,"ok":false,"reason":"' + $reason + '"}')
}

PS;

/**
 * Shared by the three that touch the folder. A folder that is a link, or that anyone but SYSTEM and Administrators
 * owns or may use, is never read, emptied or written to.
 */
const MP_BD_AGENT_PS_FOLDER = MP_BD_AGENT_PS_ANSWER . <<<'PS'
$programs = 'C:\Program Files'
$root = 'C:\Program Files\8 West IT'
$folder = 'C:\Program Files\8 West IT\BitdefenderLogs'
$trusted = @('S-1-5-18', 'S-1-5-32-544')
function Get-Kind([string]$path) {
  try { $attributes = [IO.File]::GetAttributes($path) }
  catch {
    $cause = $_.Exception.GetBaseException()
    if ($cause -is [IO.FileNotFoundException] -or $cause -is [IO.DirectoryNotFoundException]) { return 'missing' }
    throw
  }
  if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return 'link' }
  if ($attributes -band [IO.FileAttributes]::Directory) { return 'folder' }
  return 'file'
}
function Confirm-Level([string]$path) {
  $kind = Get-Kind $path
  if ($kind -eq 'missing') { Stop-Work 'folder_missing' }
  if ($kind -ne 'folder') { Stop-Work 'folder_link' }
}
function Confirm-Folder {
  foreach ($path in $programs, $root, $folder) { Confirm-Level $path }
  $acl = [IO.Directory]::GetAccessControl($folder, [Security.AccessControl.AccessControlSections]'Access, Owner')
  $sid = [Security.Principal.SecurityIdentifier]
  $safe = $acl.AreAccessRulesProtected -and $trusted -contains $acl.GetOwner($sid).Value
  foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
    if ($rule.AccessControlType -eq 'Allow' -and $trusted -notcontains $rule.IdentityReference.Value) { $safe = $false }
  }
  if (-not $safe) { Stop-Work 'folder_rights' }
}

PS;

/**
 * An existing folder with other rights than ours may hold someone's own files: it is left alone, and a person has to look.
 * Our own is not taken over either, because someone may still hold it open: it is emptied, removed and made new. Nothing is ever removed inside a subfolder, so a link that appears meanwhile leads
 * nowhere: only the link itself, or an empty folder, can go.
 */
const MP_BD_AGENT_PS_PREPARE = MP_BD_AGENT_PS_FOLDER . <<<'PS'
try {
  Confirm-Level $programs
  if ((Get-Kind $root) -eq 'missing') { [void][IO.Directory]::CreateDirectory($root) }
  Confirm-Level $root
  $kind = Get-Kind $folder
  if ($kind -ne 'missing' -and $kind -ne 'folder') { Stop-Work 'folder_link' }
  if ($kind -eq 'folder') { Confirm-Folder }
  try {
    if ($kind -eq 'folder') {
      foreach ($path in [IO.Directory]::GetFileSystemEntries($folder)) {
        $attributes = [IO.File]::GetAttributes($path)
        if ($attributes -band [IO.FileAttributes]::Directory) { [IO.Directory]::Delete($path, $false); continue }
        if (-not ($attributes -band [IO.FileAttributes]::ReparsePoint)) { [IO.File]::SetAttributes($path, [IO.FileAttributes]::Normal) }
        [IO.File]::Delete($path)
      }
      [IO.Directory]::Delete($folder, $false)
    }
    $rights = [Security.AccessControl.DirectorySecurity]::new()
    $rights.SetAccessRuleProtection($true, $false)
    $rights.SetOwner([Security.Principal.SecurityIdentifier]::new($trusted[1]))
    foreach ($id in $trusted) {
      $rights.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($id),
        [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
        [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
    }
    [void][IO.Directory]::CreateDirectory($folder, $rights)
  } catch { Stop-Work 'folder_in_use' }
  Confirm-Folder
  if ([IO.Directory]::GetFileSystemEntries($folder).Length -ne 0) { Stop-Work 'folder_in_use' }
  Write-Answer ('"free":' + [IO.DriveInfo]::new($folder.Substring(0, 1)).AvailableFreeSpace)
} catch { Write-Refusal $_ }
exit 0
PS;

/** The folder was empty before the collection, so whatever is newest in it is the log. Links and subfolders are passed over. */
const MP_BD_AGENT_PS_FIND = MP_BD_AGENT_PS_FOLDER . <<<'PS'
try {
  Confirm-Folder
  $newest = $null
  foreach ($item in [IO.DirectoryInfo]::new($folder).GetFiles()) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
    if ($null -eq $newest -or $item.LastWriteTimeUtc -gt $newest.LastWriteTimeUtc) { $newest = $item }
  }
  if ($null -eq $newest) { Stop-Work 'no_file' }
  # Windows refuses this while another program is still writing the file.
  try { $stream = [IO.File]::Open($newest.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read) }
  catch [IO.IOException] { Stop-Work 'file_busy' }
  try { $bytes = $stream.Length } finally { $stream.Dispose() }
  $name = [Text.StringBuilder]::new()
  foreach ($char in $newest.Name.ToCharArray()) {
    $code = [int]$char
    if ($code -ge 32 -and $code -le 126 -and $code -ne 34 -and $code -ne 92) { [void]$name.Append($char) }
    else { [void]$name.Append('\u' + $code.ToString('x4')) }
  }
  Write-Answer ('"file":"' + $name.ToString() + '","bytes":' + $bytes)
} catch { Write-Refusal $_ }
exit 0
PS;

/** @FILE@ is the only thing ever put into a script: base64 of a name that was checked, and is checked here again. */
const MP_BD_AGENT_PS_DELETE = MP_BD_AGENT_PS_FOLDER . <<<'PS'
try {
  try { $name = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String('@FILE@')) }
  catch { Stop-Work 'name_refused' }
  if ($name.Length -lt 1 -or $name.Length -gt 255 -or $name.Trim() -cne $name -or $name.EndsWith('.') -or
    $name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { Stop-Work 'name_refused' }
  Confirm-Folder
  $path = $folder + '\' + $name
  $kind = Get-Kind $path
  if ($kind -eq 'missing') { Write-Answer '"deleted":false' }
  elseif ($kind -ne 'file') { Stop-Work 'not_a_file' }
  else {
    try { [IO.File]::Delete($path) } catch [IO.IOException] { Stop-Work 'file_busy' }
    if ((Get-Kind $path) -ne 'missing') { Stop-Work 'file_busy' }
    Write-Answer '"deleted":true'
  }
} catch { Write-Refusal $_ }
exit 0
PS;

/**
 * The same registry key and services that the installer looks for (BitdefenderInstaller.DetectInstalled). It only
 * reads. Unlike the installer it never takes "could not read" for "not there". Capitals don't matter in the key.
 */
const MP_BD_AGENT_PS_REMOVAL = MP_BD_AGENT_PS_ANSWER . <<<'PS'
try {
  $installed = $false
  foreach ($view in [Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
    try {
      $key = $base.OpenSubKey('software\Bitdefender\Endpoint Security')
      if ($null -ne $key) { $installed = $true; $key.Dispose() }
    } finally { $base.Dispose() }
  }
  [void][Reflection.Assembly]::Load('System.ServiceProcess, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
  $services = [ServiceProcess.ServiceController]::GetServices()
  if ($services.Length -eq 0) { Stop-Work 'unreadable' }
  foreach ($service in $services) {
    if ('EPSecurityService', 'EPIntegrationService' -contains $service.ServiceName) { $installed = $true }
    $service.Dispose()
  }
  Write-Answer ('"installed":' + $(if ($installed) { 'true' } else { 'false' }))
} catch { Write-Refusal $_ }
exit 0
PS;

const MP_BD_AGENT_SCRIPTS = ['prepare' => MP_BD_AGENT_PS_PREPARE, 'find' => MP_BD_AGENT_PS_FIND, 'delete' => MP_BD_AGENT_PS_DELETE, 'removal' => MP_BD_AGENT_PS_REMOVAL];

/** The text of one script, always with the same line ends. Only 'delete' takes an argument: ['file' => a name Milepost may fetch]. */
function mp_bd_agent_script(string $name, array $args = []): string
{
    $script = MP_BD_AGENT_SCRIPTS[$name] ?? throw new InvalidArgumentException('Unknown Bitdefender script.');
    $file = $args['file'] ?? null;
    $fits = $name === 'delete' ? array_keys($args) === ['file'] && mp_bd_agent_file_name($file) && ft_pull_path(MP_BD_LOG_FOLDER . '\\' . $file) : $args === [];
    if (!$fits) throw new InvalidArgumentException('Bitdefender script argument refused.');
    $script = str_replace("\r\n", "\n", $script);
    return $name === 'delete' ? str_replace('@FILE@', base64_encode($file), $script) : $script;
}

/** Could Windows have a file of this name directly in the folder? Whether Milepost may fetch it is a later question. */
function mp_bd_agent_file_name(mixed $name): bool
{
    return is_string($name) && $name !== '' && !in_array($name, ['.', '..'], true)
        && preg_match('~\A[^\\\\/:*?"<>|\p{Cc}]{1,255}\z~u', $name) === 1;
}

/**
 * What a script answered. Without ok, reason says why: script_failed (exit code), bad_answer (not exactly one answer
 * of this script) or one of MP_BD_AGENT_REFUSALS. Facts: free; file and bytes; deleted; installed.
 *
 * @return array{ok:bool,reason:string}
 */
function mp_bd_agent_script_result(string $name, ?int $exitCode, ?string $output): array
{
    if (!isset(MP_BD_AGENT_SCRIPTS[$name])) throw new InvalidArgumentException('Unknown Bitdefender script.');
    if ($exitCode !== 0) return ['ok' => false, 'reason' => 'script_failed'];
    $bad = ['ok' => false, 'reason' => 'bad_answer'];
    $answer = ft_wire_object(trim((string)$output));
    if ($answer === null || ($answer['v'] ?? null) !== 1) return $bad;
    if (ft_keys($answer, ['v', 'ok', 'reason']) && $answer['ok'] === false && in_array($answer['reason'], MP_BD_AGENT_REFUSALS, true)) {
        return ['ok' => false, 'reason' => $answer['reason']];
    }
    $number = static fn(mixed $value): bool => is_int($value) && $value >= 0;
    $facts = match ($name) {
        'prepare' => ['free' => $number],
        'find' => ['file' => mp_bd_agent_file_name(...), 'bytes' => $number],
        'delete' => ['deleted' => is_bool(...)],
        'removal' => ['installed' => is_bool(...)],
    };
    if (!ft_keys($answer, ['v', 'ok', ...array_keys($facts)]) || $answer['ok'] !== true) return $bad;
    foreach ($facts as $fact => $valid) if (!$valid($answer[$fact])) return $bad;
    return ['ok' => true, 'reason' => ''] + array_intersect_key($answer, $facts);
}
