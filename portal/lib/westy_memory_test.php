<?php
/**
 * The Windows memory test, for Westy: three scripts that Milepost writes, and what their answers mean. No database here
 * (westy_memory_follow.php has the row, the follow-up and the result).
 *
 *   schedule  sets a one-time start of the memory test. It changes nothing on a server, a virtual computer, a computer without the
 *             test, one that has another one-time start set, or one where BitLocker is on, paused, encrypting or can't be read:
 *             the start after the test can ask for the recovery key there. A person must approve it, every time.
 *   cancel    takes that setting away, and only that one
 *   read      looks whether the setting is still there, and for the result that Windows wrote
 *
 * None of them restarts the computer. The test runs when a person does.
 */
declare(strict_types=1);
require_once __DIR__ . '/westy_threat_checks.php';

/** What a person approves. Milepost writes it, so it says the same every time. */
const WESTY_MEMORY_CARD = 'Schedule the Windows memory test on this computer. It runs the next time someone restarts it. '
    . "The computer can't be used until the test finishes, which can take from several minutes to over an hour. "
    . "Milepost won't restart the computer. If nobody restarts it within 7 days, Milepost cancels the test as soon as the computer is online. "
    . "Tell the person who uses it. Don't turn on BitLocker before that restart.";

const WESTY_MEMORY_SENT = 1500;

/** Windows' result events. 11xx is the standard result, 12xx the extended one. */
const WESTY_MEMORY_EVENTS = [1101 => 'passed', 1201 => 'passed', 1102 => 'errors', 1202 => 'errors', 1103 => 'stopped', 1104 => 'incomplete'];

/** The name Westy can ask for, and what it does. */
function westy_memory_checks(): array
{
    return ['memory_test' => 'Schedules the Windows memory test for the next time a person restarts the computer. A technician must approve it every time. It skips servers, virtual computers (VMs) and computers where BitLocker is on.'];
}

/** For the planner, next to the other checks. $state: what the server knows about a test on this computer, or ''. */
function westy_memory_instruction(string $state = ''): string
{
    return 'To test the memory, put [{"check":"memory_test"}] in probe_script, with nothing else in it. ' . westy_memory_checks()['memory_test']
        . ' Propose it when the evidence points to memory, such as several different stop codes or stop codes that often come from memory, and never as a first step. '
        . 'It is the one exception to the rule about restarts: it runs when a person next restarts the computer, and you still never restart the computer or ask Milepost to. '
        . 'Milepost reads the result by itself after that restart and puts it on the case, so do not wait for it: finish your report and say that the test is scheduled and runs at the next restart. '
        . 'If the test was not scheduled, tell the technician the reason in its answer and do not try to schedule it in another way.' . ($state === '' ? '' : ' ' . $state);
}

/**
 * Once: what Windows starts next, one time only: 'none', 'test' or 'other'. Read from the start settings themselves, because bcdedit
 * answers in the language of Windows.
 */
const WESTY_MEMORY_PS = <<<'PS'
$test='{b2721d73-1db4-4c62-bf78-c548a880142d}';$boot='HKLM:\BCD00000000\Objects';$tool="$env:SystemRoot\System32\bcdedit.exe"
function Once{
$k="$boot\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\Elements"
if(!(Test-Path -LiteralPath $k)){throw '!no start settings'}
if(!(Test-Path -LiteralPath "$k\24000002")){return 'none'}
$o=@((Get-ItemProperty -LiteralPath "$k\24000002").Element|Where-Object{$_})
if(!$o.Count){'none'}elseif($o.Count -eq 1 -and $o[0] -eq $test){'test'}else{'other'}}
function Booted{Utc (Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15).LastBootUpTime}
PS;

const WESTY_MEMORY_PS_SCHEDULE = <<<'PS'
function Locked{
$v=@(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -OperationTimeoutSec 15)
if($v.Count -ne 1){return $null}
$p=Invoke-CimMethod -InputObject $v[0] -MethodName GetProtectionStatus -OperationTimeoutSec 15
$c=Invoke-CimMethod -InputObject $v[0] -MethodName GetConversionStatus -OperationTimeoutSec 15
if($p.ReturnValue -ne 0 -or $c.ReturnValue -ne 0 -or $null -eq $p.ProtectionStatus -or $null -eq $c.ConversionStatus){return $null}
$p.ProtectionStatus -ne 0 -or $c.ConversionStatus -ne 0}
function Refusal{
$s=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15
if($s.ProductType -ne 1){return 'server'}
$c=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15;$m="$($c.Manufacturer) $($c.Model)"
if(!$m.Trim()){throw '!no model'}
if($m -match 'virtual|vmware|qemu|kvm|xen|bochs|parallels|innotek|amazon ec2|google compute|openstack|bhyve|ovirt|nutanix|standard pc'){return 'virtual'}
if(!(Test-Path -LiteralPath "$boot\$test") -or !(Test-Path -LiteralPath $tool)){return 'no_test'}
switch(Once){'test'{return 'already'}'other'{return 'other_start'}}
$b=try{Locked}catch{$null}
if($null -eq $b){return 'bitlocker_unread'}
if($b){return 'bitlocker'}}
$r.result='not_read'
Part 'Computer' {
$r.booted=Booted
$why=Refusal
if($why){$r.result=$why;return}
$r.result='not_set'
try{$null=& $tool /bootsequence '{memdiag}'}catch{}
if((Once) -eq 'test'){$r.result='scheduled'}}
PS;

const WESTY_MEMORY_PS_CANCEL = <<<'PS'
$r.result='not_read'
Part 'Computer' {
$r.booted=Booted
$at=Once
if($at -ne 'test'){$r.result=@{none='gone';other='other_start'}[$at];return}
$r.result='not_set'
try{$null=& $tool /deletevalue '{bootmgr}' bootsequence}catch{}
if((Once) -eq 'none'){$r.result='canceled'}}
PS;

/** Windows writes the result when somebody signs in after the test, so an answer without one also says whether anybody has. */
const WESTY_MEMORY_PS_READ = <<<'PS'
Part 'Computer' {$r.booted=Booted;$r.start=Once}
$r.signed_in=@(Get-Process explorer -ErrorAction SilentlyContinue).Count -gt 0
Put 'results' @(Log 'System' "Provider[@Name='Microsoft-Windows-MemoryDiagnostics-Results'] and (EventID=1101 or EventID=1102 or EventID=1103 or EventID=1104 or EventID=1201 or EventID=1202)" 120 6 30|ForEach-Object{[ordered]@{at=Utc $_.TimeCreated;id=[int]$_.Id}}) 6
PS;

/** One of the three scripts. The check in the answer tells them apart. */
function westy_memory_script(string $which): string
{
    static $built = [];
    $body = ['schedule' => WESTY_MEMORY_PS_SCHEDULE, 'cancel' => WESTY_MEMORY_PS_CANCEL, 'read' => WESTY_THREAT_PS_LOG . "\n" . WESTY_MEMORY_PS_READ][$which]
        ?? throw new InvalidArgumentException('There is no such memory test script.');
    // A Windows checkout gives this file other line ends. The bytes are compared, so they must be the same everywhere.
    return $built[$which] ??= strtr(str_replace(["\r", '@CHECK@', '@MAX@'], ['', 'memory_test_' . $which, (string)WESTY_MEMORY_SENT],
        implode("\n", [WESTY_THREAT_PS_START, WESTY_MEMORY_PS, $body, 'Emit'])), WESTY_THREAT_PS_SHORT);
}

/** 'schedule', 'cancel' or 'read' when these bytes are exactly that script, else null. */
function westy_memory_identity(string $script): ?string
{
    foreach (['schedule', 'cancel', 'read'] as $which) if (hash_equals(westy_memory_script($which), $script)) return $which;
    return null;
}

/** Whether this was the scheduling, also in the words of an earlier release: a job can be out while Milepost is updated. */
function westy_memory_ran(string $script): bool
{
    return str_contains($script, "\$r=[ordered]@{check='memory_test_schedule';");
}

const WESTY_MEMORY_BY_HAND = 'This command refers to the Windows memory test, and Milepost cannot confirm that its usual safety checks apply. After that test, Windows can ask for the BitLocker recovery key. Westy has a check for this, called memory_test. A person must decide.';

/** Any other script that names the memory test tool or what Windows starts once. No review lets it run without a person. Reading the results in the log is not meant. */
function westy_memory_by_hand(string $script): bool
{
    return preg_match('/memdiag|mdsched|bootsequence|b2721d73-1db4-4c62-bf78|MemoryDiagnostic\\\\/i', str_replace(["'", '"', '`', '^'], '', $script)) === 1 && westy_memory_identity($script) !== 'schedule';
}

/** A date and time that exists. The form only looks at how it is written, and MySQL refuses 2026-02-31. */
function westy_memory_real_time(mixed $at): bool
{
    $time = is_string($at) ? DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $at) : false;
    return $time !== false && $time->format('Y-m-d H:i:s') === $at && $at > '1970-01-02';
}

/** What the computer answered to one of the scripts, or null when it is no answer to it. */
function westy_memory_read(string $which, string $output): ?array
{
    $data = json_decode(trim($output), true, 8);
    if (!is_array($data) || ($data['check'] ?? null) !== 'memory_test_' . $which) return null;
    $form = ['now_utc' => 'time', 'booted' => 'time', 'left_out' => ['results' => 'number']] + ($which === 'read'
        ? ['start' => 'none|test|other', 'signed_in' => 'yes/no', 'results' => [['at' => 'time', 'id' => 'number']]]
        : ['result' => $which === 'schedule' ? 'scheduled|not_set|not_read|server|virtual|no_test|already|other_start|bitlocker|bitlocker_unread' : 'canceled|not_set|not_read|gone|other_start']);
    $dropped = 0;
    $got = westy_threat_form($data, $form, $dropped, ['check', 'not_read']);
    if (!isset($got['now_utc']) || $dropped > 0) return null;
    foreach ([$got['now_utc'], $got['booted'] ?? $got['now_utc'], ...array_column($got['results'] ?? [], 'at')] as $at) if (!westy_memory_real_time($at)) return null;
    // A result that could not be looked for is not "no result".
    if ($which === 'read') return isset($got['start'], $got['signed_in']) && is_array($got['results'] ?? null) && ($data['not_read'] ?? null) === [] ? $got : null;
    return isset($got['result']) ? $got : null;
}

/** Why the test was not scheduled, for the technician. Nothing was changed in any of these. */
function westy_memory_refusals(): array
{
    return [
        'server' => 'The memory test was not scheduled because this is a server. Nothing was changed.',
        'virtual' => 'The memory test was not scheduled because this is a virtual computer (VM). Test the memory of the computer it runs on instead. Nothing was changed.',
        'no_test' => "The memory test was not scheduled because Windows' memory test is not set up on this computer. Nothing was changed.",
        'already' => 'The memory test was not scheduled by Milepost because it is already set for the next restart. Milepost did not set it, so it does not follow it or cancel it. Nothing was changed.',
        'other_start' => 'The memory test was not scheduled because something else is already set to start once at the next restart. Nothing was changed.',
        'bitlocker' => 'The memory test was not scheduled because BitLocker is on. After the test, Windows can ask for the recovery key. Nothing was changed. To test this computer by hand, have its recovery key ready first.',
        'bitlocker_unread' => 'The memory test was not scheduled because Milepost could not tell whether BitLocker is on. After the test, Windows can ask for the recovery key. Nothing was changed. To test this computer by hand, check BitLocker first.',
        'not_read' => 'The memory test was not scheduled because Milepost could not check this computer first. Nothing was changed.',
    ];
}

const WESTY_MEMORY_SCHEDULED = 'The memory test is scheduled. It runs the next time someone restarts this computer. Milepost did not restart it. '
    . 'After that restart Milepost reads the result by itself and puts it on the case. If nobody restarts it within 7 days, Milepost cancels the test as soon as the computer is online.';
const WESTY_MEMORY_NO_ANSWER = 'The computer did not confirm the setting, so it is not known whether the memory test is scheduled. Milepost checks it by itself and puts what it finds on the case.';

/** What the scheduling answered, before it is stored in the case and any AI reads it: only words of ours. */
function westy_memory_answer(string $output): string
{
    $got = westy_memory_read('schedule', $output);
    $result = $got['result'] ?? null;
    // Windows may have taken the setting although it could not be read back. The follow-up finds out.
    if ($result === 'not_set') $result = null;
    return json_encode(['check' => 'memory_test', 'scheduled' => $result === null ? 'not known' : $result === 'scheduled',
        'note' => $result === null ? WESTY_MEMORY_NO_ANSWER : ($result === 'scheduled' ? WESTY_MEMORY_SCHEDULED : westy_memory_refusals()[$result])], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
}

/**
 * What Windows found in the test that ran after $since (the computer's own clock), or null: no result yet. Errors in any of them count
 * more than anything else.
 *
 * @return ?array{outcome:string,event_id:int,event_at:string}
 */
function westy_memory_found(array $results, string $since): ?array
{
    $found = null;
    $order = ['errors', 'passed', 'stopped', 'incomplete'];
    foreach ($results as $row) {
        $outcome = WESTY_MEMORY_EVENTS[$row['id'] ?? 0] ?? null;
        if ($outcome === null || ($row['at'] ?? '') < $since) continue;
        if ($found === null || array_search($outcome, $order, true) < array_search($found['outcome'], $order, true)) $found = ['outcome' => $outcome, 'event_id' => $row['id'], 'event_at' => $row['at']];
    }
    return $found;
}

/** How a test ended: the heading and what it means. The same words on the case, in the ticket and in the email. */
function westy_memory_outcomes(): array
{
    return [
        'passed' => ['No memory errors found', 'This Windows memory test found none. One test does not prove that the memory is good: a fault that comes and goes can be missed.'],
        'errors' => ['Memory errors found', 'The Windows memory test found errors. The memory, its slot or its settings are likely faulty. Back up this computer soon, then test or replace the memory modules one at a time.'],
        'stopped' => ['The memory test was stopped', 'Someone stopped the test on the computer before it finished, so it says nothing about the memory.'],
        'incomplete' => ['The memory test could not finish', 'Windows could not finish the test, so it says nothing about the memory.'],
        'not_found' => ['No memory test result found', 'The computer was restarted, but Windows recorded no result that Milepost could read. This is not a pass.'],
        'expired' => ['The memory test was canceled', 'Nobody restarted the computer within 7 days, so Milepost took the setting away. The test did not run.'],
        'canceled' => ['The memory test was canceled', 'A technician canceled it before the computer was restarted. The test did not run.'],
        'not_scheduled' => ['The memory test was not scheduled', ''],
        'left' => ['Milepost stopped following the memory test', 'This computer was removed or moved to another client. If the test is still set, it runs at the next restart.'],
        'unreachable' => ['Milepost stopped following the memory test', 'Milepost got no usable answer from the computer for 90 days. If the test is still set, it runs at the next restart.'],
    ];
}
