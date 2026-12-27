<?php
/** Self-Healing v2 approval/catalog contract tests — hermetic and DB-free. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false) { fwrite(STDERR, "no temp dir\n"); exit(2); }
$prefix = 'mp-self-heal-v2-integration-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $prefix . bin2hex(random_bytes(8));
$cleanup = static function () use (&$root, $tmpParent, $prefix): void {
    $real = is_dir($root) ? realpath($root) : false;
    if ($real === false || is_link($root)) return;
    $realN = str_replace('\\', '/', $real); $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0 || strncmp(basename($realN), $prefix, strlen($prefix)) !== 0) return;
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $p) { if ($p->isFile() || is_link($p->getPathname())) @unlink($p->getPathname()); else @rmdir($p->getPathname()); }
    @rmdir($real);
};
register_shutdown_function($cleanup);
if (!@mkdir($root . '/portal/lib', 0700, true) || !@mkdir($root . '/portal/config', 0700, true)) {
    fwrite(STDERR, "fixture setup failed\n"); exit(2);
}
$source = dirname(__DIR__) . '/lib';
foreach (['bootstrap.php', 'scripts.php', 'script_catalog.php', 'script_runs.php', 'self_healing.php', 'automation.php', 'automation_approval.php',
    'baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','repair_observation.php','repair_execution.php','repair_recipes.php','westy_case_check_parser.php','script_catalog_pins.php','westy_alert_queue.php','westy_queue_policy.php'] as $file) {
    if (!@copy($source . '/' . $file, $root . '/portal/lib/' . $file)) {
        fwrite(STDERR, "copy failed\n"); exit(2);
    }
}
$config = "<?php\nreturn " . var_export([
    'db' => ['host' => '127.0.0.1', 'port' => 1, 'name' => 'mp_self_heal_unreachable',
             'user' => 'mp_self_heal_unreachable', 'pass' => '', 'charset' => 'utf8mb4'],
], true) . ";\n";
if (file_put_contents($root . '/portal/config/config.php', $config) === false) exit(2);
echo "MP_TEMP_ROOT=$root\n";

if (!function_exists('mb_internal_encoding')) { function mb_internal_encoding($encoding = null) { return true; } }
require_once $root . '/portal/lib/automation.php';
require_once $root . '/portal/lib/automation_approval.php';

$PASS = 0; $FAIL = 0;
function sht(string $name, bool $ok): void
{
    global $PASS, $FAIL;
    if ($ok) { $PASS++; echo "  ok  $name\n"; } else { $FAIL++; echo "FAIL  $name\n"; }
}

$entry = null;
foreach (mp_builtin_script_catalog() as $candidate) {
    if (($candidate['key'] ?? '') === 'fix_restart_spooler') { $entry = $candidate; break; }
}
sht('fixture finds the canonical eligible script', is_array($entry));
if (!is_array($entry)) exit(1);
$script = [
    'id' => 17, 'tenant_id' => 7, 'name' => $entry['name'], 'description' => $entry['description'],
    'language' => $entry['language'],
    'platform' => $entry['language'], 'body' => $entry['body'], 'risk_level' => $entry['risk_level'],
    'generated_by_ai' => 0, 'ai_review_status' => 'none', 'review_required' => 1, 'version' => 3,
    'catalog_key' => $entry['key'], 'catalog_revision' => mp_catalog_revision($entry),
    'catalog_imported_at' => '2026-08-21 12:34:56',
];
$profile = mp_catalog_self_heal_profile_for_script($script);
sht('exact imported script resolves one approved self-heal profile', is_array($profile));
sht('NULL community columns preserve built-in self-heal eligibility and fingerprint bytes',
    is_array(mp_catalog_self_heal_profile_for_script(array_merge($script, [
        'community_publication_id' => null, 'community_publisher_tenant_id' => null,
    ])))
    && automation_approval_script_fingerprint(array_merge($script, [
        'community_publication_id' => null, 'community_publisher_tenant_id' => null,
    ])) === automation_approval_script_fingerprint($script));
sht('global or unprovenanced scripts cannot resolve a self-heal profile',
    mp_catalog_self_heal_profile_for_script(array_merge($script, ['tenant_id' => null])) === null
    && mp_catalog_self_heal_profile_for_script(array_diff_key($script,
        ['catalog_key' => true, 'catalog_revision' => true, 'catalog_imported_at' => true])) === null);
sht('wrong-key, stale, or malformed provenance cannot resolve a self-heal profile',
    mp_catalog_self_heal_profile_for_script(array_merge($script, ['catalog_key' => 'fix_ensure_bits_running'])) === null
    && mp_catalog_self_heal_profile_for_script(array_merge($script, ['catalog_revision' => str_repeat('0', 64)])) === null
    && mp_catalog_self_heal_profile_for_script(array_merge($script, ['catalog_imported_at' => ''])) === null);
sht('local body, name, and description edits cannot resolve a self-heal profile',
    mp_catalog_self_heal_profile_for_script(array_merge($script, ['body' => $script['body'] . "\n# drift"])) === null
    && mp_catalog_self_heal_profile_for_script(array_merge($script, ['name' => 'Local rename'])) === null
    && mp_catalog_self_heal_profile_for_script(array_merge($script, ['description' => 'Local edit'])) === null);
sht('community provenance cannot acquire a built-in self-heal profile even with exact built-in bytes',
    mp_catalog_self_heal_profile_for_script(array_merge($script, [
        'community_publication_id' => 51, 'community_publisher_tenant_id' => 9,
    ])) === null
    && mp_catalog_self_heal_profile_for_script(array_merge($script, [
        'community_publication_id' => 51,
    ])) === null
    && mp_catalog_self_heal_profile_for_script(array_merge($script, [
        'catalog_key' => 'community_' . str_repeat('a', 32),
        'community_publication_id' => 51, 'community_publisher_tenant_id' => 9,
    ])) === null);
$bound = self_healing_v2_profile_bind(41, $profile ?? [], 'svc_running:Spooler');
sht('approved profile binds its exact alert identity', !empty($bound['ok']));
$automation = [
    'id' => 41, 'tenant_id' => 7, 'script_id' => 17, 'name' => 'Spooler recovery',
    'match_rule' => 'svc_running:Spooler', 'match_severity' => 'critical',
    'scope_type' => 'global', 'scope_id' => null,
    'cooldown_min' => (int)($profile['cooldown_min'] ?? 0),
    'max_per_day' => (int)($profile['max_per_day'] ?? 0),
    'v2_policy' => $bound['policy'] ?? null,
];
$contract = automation_v2_contract($automation, $script);
sht('automation, policy, and canonical script form a valid v2 contract', !empty($contract['ok']) && $contract['mode'] === 'v2');
sht('v2 contract requires exact same positive tenant ownership',
    empty(automation_v2_contract(array_merge($automation, ['tenant_id' => 8]), $script)['ok'])
    && empty(automation_v2_contract($automation, array_merge($script, ['tenant_id' => 8]))['ok'])
    && empty(automation_v2_contract(array_merge($automation, ['tenant_id' => null]), $script)['ok']));
sht('a body edit makes the canonical script ineligible', empty(automation_v2_contract($automation, array_merge($script, ['body' => $script['body'] . "\n# drift"]))['ok']));
sht('a broadened base rule invalidates the v2 contract', empty(automation_v2_contract(array_merge($automation, ['match_rule' => 'svc_running']), $script)['ok']));
$weaker = $automation; $weaker['cooldown_min'] = 0;
sht('a weakened cooldown invalidates the v2 contract', empty(automation_v2_contract($weaker, $script)['ok']));
$legacy = $automation; unset($legacy['v2_policy']);
sht('a real legacy row remains explicitly legacy-compatible', automation_v2_contract($legacy, $script)['mode'] === 'legacy');

$scriptFp = automation_approval_script_fingerprint($script);
$legacyFp = automation_approval_automation_fingerprint($legacy, $scriptFp);
$v2Fp = automation_approval_automation_fingerprint($automation, $scriptFp);
sht('legacy approval fingerprint remains a valid lowercase SHA-256', (bool)preg_match('/^[0-9a-f]{64}$/D', $legacyFp));
sht('adding a v2 policy creates a distinct approval revision', $v2Fp !== '' && !hash_equals($legacyFp, $v2Fp));
$approvedDecision = [['id' => 1, 'fingerprint' => $v2Fp, 'decision' => 'approved']];
sht('canonical v2 contract may resolve its exact approval revision',
    automation_approval_subject_state('automation', $automation, $script, $approvedDecision) === MP_APPROVAL_APPROVED);
$driftedScript = array_merge($script, ['body' => $script['body'] . "\n# drift"]);
sht('catalog drift makes an otherwise matching approval decision malformed',
    automation_approval_subject_state('automation', $automation, $driftedScript, $approvedDecision) === MP_APPROVAL_MALFORMED);
sht('catalog drift cannot mint a locked approval fingerprint',
    mp_locked_fingerprint('automation', $automation, $driftedScript) === '');
$changedPolicy = $automation;
$changedPolicy['v2_policy']['tenant_hourly_cap'] = 9;
sht('changing a v2 safety limit invalidates the approval fingerprint', automation_approval_automation_fingerprint($changedPolicy, $scriptFp) !== $v2Fp);
sht('weakened safety is malformed even when its own fingerprint was previously approved',
    automation_approval_subject_state('automation', $changedPolicy, $script,
        [['id' => 2, 'fingerprint' => automation_approval_automation_fingerprint($changedPolicy, $scriptFp), 'decision' => 'approved']])
        === MP_APPROVAL_MALFORMED);
$badPolicy = $automation;
$badPolicy['v2_policy']['match_instance'] = null;
sht('malformed v2 policy cannot mint an approval fingerprint', automation_approval_automation_fingerprint($badPolicy, $scriptFp) === '');

// A fix that cannot run says what a person can really do about it.
$imported = static function (string $key) use ($script): array {
    $e = array_column(mp_builtin_script_catalog(), null, 'key')[$key];
    return array_merge($script, ['name' => $e['name'], 'description' => $e['description'], 'language' => $e['language'], 'platform' => $e['language'],
        'body' => $e['body'], 'risk_level' => $e['risk_level'], 'catalog_key' => $key, 'catalog_revision' => mp_catalog_revision($e)]);
};
foreach (['fix_ensure_bits_running', 'fix_ensure_wuauserv_running', 'fix_restart_overdue'] as $key) {
    sht("$key never runs by itself any more, so its fix says to delete it",
        automation_broken_builtin_words($imported($key)) === ['Milepost no longer runs this built-in fix by itself.', 'You can delete it.']);
    sht("$key: once it has run it cannot be deleted, so its fix says to turn it off",
        automation_broken_builtin_words($imported($key), true) === ['Milepost no longer runs this built-in fix by itself.', 'Turn it off, and it leaves this list.']);
    $old = ['id' => 6, 'is_enabled' => 0, 'v2_policy' => $automation['v2_policy']];
    sht("$key: a fix that is off and has run is only history", automation_is_history($old, $imported($key), [6 => true]));
    sht("$key: a fix that is on, has never run, or is not made from the built-in's own settings stays on the lists",
        !automation_is_history(['is_enabled' => 1] + $old, $imported($key), [6 => true])
        && !automation_is_history($old, $imported($key), [])
        && !automation_is_history($old, $imported($key), [7 => true])
        && !automation_is_history(['v2_policy' => null] + $old, $imported($key), [6 => true]));
}
sht('a fix that Milepost still runs is never only history, whatever its script looks like now',
    !automation_is_history(['id' => 6, 'is_enabled' => 0] + $automation, $script, [6 => true])
    && !automation_is_history(['id' => 6, 'is_enabled' => 0] + $automation, $driftedScript, [6 => true])
    && !automation_is_history(['id' => 6, 'is_enabled' => 0] + $automation, [], [6 => true])
    && !automation_is_history([], [], [6 => true]));
$again = ['Its script is not the current built-in version.',
    'To let it run again: open the Fix library tab, choose “Import built-in scripts”, tick this script, then choose “Import selected scripts”.'];
sht('a fix with an older or edited copy of its script says to import the script again',
    automation_broken_builtin_words($driftedScript) === $again
    && automation_broken_builtin_words(array_merge($script, ['description' => 'Older words', 'catalog_revision' => str_repeat('0', 64)])) === $again);
$choose = ['It no longer matches the built-in fix it was made from.', 'Edit it, choose the script and the alert again, then save.'];
sht('a fix with the current script but other settings, or with a script that was never a built-in, says to choose again',
    automation_broken_builtin_words($script) === $choose
    && automation_broken_builtin_words(array_diff_key($script, ['catalog_key' => true, 'catalog_revision' => true, 'catalog_imported_at' => true])) === $choose
    && automation_broken_builtin_words([]) === $choose);

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
