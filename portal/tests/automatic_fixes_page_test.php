<?php
/**
 * automation.php (Scripts and fixes): runs the real page in a child process behind a synthetic administrator
 * or technician, with the libraries it reads stubbed, and checks what the page shows and what it lets
 * someone do.
 *
 * The page has one list of what runs by itself, with one status per row. The checks that matter most:
 *   - the status is the first thing that really stops the row, in the order the server applies it, and a row
 *     reads "On" only when nothing does;
 *   - "Turn off" is on every row that is on; "Turn on" only where the server would accept it (the row is off
 *     and approved); a row that is not approved offers "Review" instead;
 *   - every form still posts csrf, action and id, and a technician gets no form at all;
 *   - the four tabs, the old anchors, and the forms' field names are all still in the page.
 * No database, no network. Every name here is made up.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/page_head_standin.php';
$count = 0;
function fixes_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }

$root = sys_get_temp_dir() . '/mp-automatic-fixes-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
copy(__DIR__ . '/../public/automation.php', $root . '/public/automation.php');
$libs = ['render', 'tenancy', 'scripts', 'script_library_navigation', 'automation', 'automation_approval', 'automation_rollup', 'ai', 'guide', 'script_catalog'];
$written = array_merge(['public/automation.php', 'run.php'], array_map(static fn (string $l): string => "lib/$l.php", $libs));
$written[] = install_page_help_fixture($root);
register_shutdown_function(static function () use ($root, $written): void {
    foreach ($written as $file) @unlink($root . '/' . $file);
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root);
});
file_put_contents($root . '/lib/render.php', <<<'PHP'
<?php
const MP_ASSET_VER = 'synthetic';
/** A statement that answers with rows chosen by the text of its query. */
final class FxStatement {
    public function __construct(private array $rows) {}
    public function execute(array $params = []): bool { return true; }
    public function fetchAll(): array { return $this->rows; }
}
final class FxDb {
    public function prepare(string $sql): FxStatement { return new FxStatement(fx_rows_for($sql)); }
}
function fx_rows_for(string $sql): array {
    $s = $GLOBALS['fx']['scopes'];
    if (str_contains($sql, 'FROM agents')) return $s['agents'];
    if (str_contains($sql, 'FROM sites')) return $s['sites'];
    if (str_contains($sql, 'FROM device_groups')) return $s['groups'];
    return $s['clients'];
}
function db(): FxDb { return new FxDb(); }
function enforce_https(): void {}
function require_login(): array { return ['id' => 7, 'role' => $GLOBALS['fx']['role'], 'tenant_id' => 1]; }
function csrf_token(): string { return 'synthetic-csrf'; }
function csrf_check(): void {}
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function time_ago(?string $when): string { return $when ? 'some time ago' : 'never'; }
function audit(...$args): void { $GLOBALS['fx_audits'][] = $args; }
function layout_header(...$args): void { $GLOBALS['title'] = (string)$args[0]; }
function layout_footer(...$args): void { $GLOBALS['footer_calls'] = ($GLOBALS['footer_calls'] ?? 0) + 1; }
PHP . "\n" . page_head_source());   // the real page head and row of tabs (lib/render.php), as the page prints them
file_put_contents($root . '/lib/tenancy.php', <<<'PHP'
<?php
function tenant_require(): int { return 1; }
function tenant_query($db, string $sql, array $params = []): FxStatement { return new FxStatement(fx_rows_for($sql)); }
PHP);
file_put_contents($root . '/lib/scripts.php', <<<'PHP'
<?php
function scripts_list(): array { return $GLOBALS['fx']['scripts']; }
function schedules_list(): array { return $GLOBALS['fx']['schedules']; }
function schedule_set_enabled(int $id, bool $on): array { return $GLOBALS['fx']['toggle_result']; }
function script_get(int $id): ?array { foreach ($GLOBALS['fx']['scripts'] as $s) if ((int)$s['id'] === $id) return $s + ['body' => "Write-Output 'synthetic'"]; return null; }
function scheduled_scripts_enabled($section = null): bool { return (bool)$GLOBALS['fx']['gates']['sched']; }
/** As many computers as the fixture says this scope reaches. */
function schedule_scope_agents(string $type, ?int $id): array { return array_fill(0, (int)($GLOBALS['fx']['reach'][$type . ':' . ($id ?? '')] ?? 0), 1); }
PHP);
file_put_contents($root . '/lib/script_library_navigation.php', <<<'PHP'
<?php
function mp_script_library_source_nav(string $source): void { echo '<nav id="source-nav" data-source="' . $source . '"></nav>'; }
PHP);
file_put_contents($root . '/lib/automation.php', <<<'PHP'
<?php
function automations_list_with_v2(): array { return $GLOBALS['fx']['automations']; }
function automation_set_enabled(int $id, bool $on): array { return $GLOBALS['fx']['toggle_result']; }
function automation_v2_contract(array $row, array $script): array { return ['ok' => !empty($row['contract_ok']), 'mode' => isset($row['v2_policy']) ? 'v2' : 'legacy']; }
function automations_that_ran(): array { return array_fill_keys($GLOBALS['fx']['ran'] ?? [], true); }
function automation_is_history(array $automation, array $script, array $ran): bool { return !empty($automation['old_builtin']) && empty($automation['is_enabled']) && isset($ran[(int)$automation['id']]) && ($script['id'] ?? 0) === 1; }
function automation_broken_builtin_words(array $script, bool $ran = false): array { return ['Synthetic reason for script ' . ($script['id'] ?? 'none') . '.', $ran ? 'Synthetic way out after a run.' : 'Synthetic way out.']; }
function automation_playbook_templates(): array { return $GLOBALS['fx']['templates']; }
function automation_enabled(): bool { return (bool)$GLOBALS['fx']['gates']['event']; }
function automation_recent_runs(int $limit = 30): array { return $GLOBALS['fx']['runs']; }
function self_healing_v2_recent_outcome_map_by_job($db, array $jobIds): array {
    if ($GLOBALS['fx']['outcomes'] === null) throw new RuntimeException('synthetic: the outcomes cannot be read');
    $out = [];
    foreach ($GLOBALS['fx']['outcomes'] as $job => $state) $out[(int)$job] = ['outcome_state' => $state];
    return $out;
}
function phase4_readiness_snapshot(...$args): array {
    return ['production_ready' => false, 'summary' => 'Synthetic summary.', 'readiness_reasons' => ['Synthetic reason.'],
            'items' => [['label' => 'Scheduled tasks', 'gate' => 'automation.scheduled_enabled', 'status' => 'gate_off', 'detail' => 'Synthetic detail.']]];
}
PHP);
file_put_contents($root . '/lib/automation_approval.php', <<<'PHP'
<?php
const MP_APPROVAL_APPROVED = 'approved';
const MP_APPROVAL_REJECTED = 'rejected';
const MP_APPROVAL_UNREVIEWED = 'unreviewed';
const MP_APPROVAL_STALE = 'stale';
const MP_APPROVAL_MISSING_REFERENCE = 'missing_reference';
const MP_APPROVAL_AI_REVIEW = 'ai_review_required';
const MP_APPROVAL_STORAGE = 'storage_unavailable';
const MP_APPROVAL_MALFORMED = 'malformed';
function automation_approval_label(string $state, ?string $source = null): string {
    if ($state === 'approved' && $source === 'standing') return 'Approved by the built-in scripts policy';
    return ['approved' => 'Approved', 'rejected' => 'Rejected', 'unreviewed' => 'Not reviewed', 'stale' => 'Changed since approval',
            'missing_reference' => 'Reference missing', 'ai_review_required' => 'AI review required',
            'storage_unavailable' => 'Approval status unavailable', 'malformed' => 'Cannot be validated'][$state] ?? 'Unknown';
}
function automation_approval_effective_state(string $subject, string $script): string {
    if ($subject === 'approved' && $script === 'approved') return 'approved';
    return $subject !== 'approved' ? $subject : $script;
}
function automation_approval_state(string $kind, int $id): array {
    $scriptState = static function (int $sid): string { foreach ($GLOBALS['fx']['scripts'] as $s) if ((int)$s['id'] === $sid) return (string)$s['state']; return 'missing_reference'; };
    if ($kind === 'script') {
        $row = array_column($GLOBALS['fx']['scripts'], null, 'id')[$id] ?? [];
        return ['state' => $scriptState($id), 'fingerprint' => '', 'script_state' => ''] + array_intersect_key($row, ['policy_note'=>true]);
    }
    foreach ($GLOBALS['fx'][$kind === 'schedule' ? 'schedules' : 'automations'] as $row) {
        if ((int)$row['id'] === $id) return ['state' => (string)$row['state'], 'fingerprint' => '', 'script_state' => $scriptState((int)$row['script_id'])]
            + array_intersect_key($row, ['standing_approval' => true, 'policy_note' => true]);
    }
    return ['state' => 'missing_reference', 'fingerprint' => '', 'script_state' => 'missing_reference'];
}
PHP);
file_put_contents($root . '/lib/automation_rollup.php', <<<'PHP'
<?php
function automation_rollup(): array {
    $kind = ['total' => 1, 'labels' => ['Approved' => 1]];
    return ['data_available' => true, 'kinds' => ['script' => $kind, 'schedule' => $kind, 'automation' => $kind]];
}
PHP);
file_put_contents($root . '/lib/ai.php', "<?php\nfunction ai_assistant_approval_state(): array { return ['state' => 'unreviewed']; }\n");
file_put_contents($root . '/lib/guide.php', <<<'PHP'
<?php
function mp_guide_handle_dismiss(string $page): void {}
function mp_guide_current(): ?array { return $GLOBALS['fx']['guide']; }
function mp_guide_set(...$args): void {}
PHP);
file_put_contents($root . '/lib/script_catalog.php', <<<'PHP'
<?php
function mp_catalog_self_heal_profile_for_script(array $script): ?array { return null; }
function mp_catalog_schedule_hint_for(string $name): ?array { return null; }
PHP);
file_put_contents($root . '/run.php', <<<'PHP'
<?php
$input = json_decode((string)stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
$GLOBALS['fx'] = $input['fx']; $GLOBALS['title'] = '';
$_GET = $input['get']; $_POST = $input['post'] ?? []; $_SESSION = [];
$_SERVER['REQUEST_METHOD'] = isset($input['post']) ? 'POST' : 'GET';
register_shutdown_function(static function (): void {
    echo "\n__TEST_STATE__" . json_encode(['title' => $GLOBALS['title'], 'footer_calls' => $GLOBALS['footer_calls'] ?? 0,
        'audits' => $GLOBALS['fx_audits'] ?? [], 'flash' => $_SESSION['mp_flash'] ?? []]);
});
require __DIR__ . '/public/automation.php';
PHP);

$script = static fn (int $id, string $name, string $state, string $lang = 'powershell'): array
    => ['id' => $id, 'name' => $name, 'language' => $lang, 'risk_level' => 'low', 'description' => 'Synthetic.', 'version' => 4, 'run_count' => 3,
        'updated_at' => '2026-11-01 10:00:00', 'tenant_id' => 1, 'state' => $state];
$sched = static fn (int $id, string $name, int $on, string $state, int $scriptId = 1, array $more = []): array
    => $more + ['id' => $id, 'name' => $name, 'script_id' => $scriptId, 'script_name' => 'Clear temp files', 'scope_type' => 'client', 'scope_id' => 10,
                'recurrence' => 'daily', 'at_time' => '02:00:00', 'dow' => null, 'interval_min' => null, 'is_enabled' => $on, 'last_run_at' => null, 'state' => $state];
$fix = static fn (int $id, string $name, int $on, string $state, array $more = []): array
    => $more + ['id' => $id, 'name' => $name, 'script_id' => 1, 'script_name' => 'Clear temp files', 'match_rule' => 'disk_pct:C:', 'match_severity' => 'warning',
                'scope_type' => 'global', 'scope_id' => null, 'cooldown_min' => 240, 'max_per_day' => 2, 'is_enabled' => $on, 'state' => $state];
$policy = ['match_rule_key' => 'disk_pct:C:', 'verification_timeout_min' => 15, 'circuit_failure_limit' => 3, 'circuit_window_min' => 60,
           'tenant_hourly_cap' => 20, 'eligible_seen_within_min' => 10];
$fx = [
    'role' => 'admin',
    'gates' => ['event' => true, 'sched' => true],
    'scopes' => ['clients' => [['id' => 10, 'name' => 'Harbor <b>Dental</b>']], 'sites' => [], 'groups' => [['id' => 5, 'name' => 'Kiosks']], 'agents' => [['id' => 99, 'name' => 'FRONT-DESK']]],
    'reach' => ['client:10' => 3, 'global:' => 5, 'device:99' => 0, 'group:5' => 0],
    'scripts' => [$script(1, 'Clear temp files', 'approved'), $script(2, 'Draft fix', 'unreviewed', 'bash'), $script(3, 'Assistant draft', 'ai_review_required', 'cmd'), $script(4, 'Turned down', 'rejected')],
    'schedules' => [
        $sched(1, 'A on and approved', 1, 'approved', 1, ['last_run_at' => '2026-11-09 02:00:00']),
        $sched(2, 'B off and approved', 0, 'approved', 1, ['recurrence' => 'weekly', 'dow' => 0, 'at_time' => '03:00:00']),
        $sched(3, 'C off, never approved', 0, 'unreviewed'),
        $sched(4, 'D on, changed since approval', 1, 'stale', 1, ['recurrence' => 'interval', 'interval_min' => 30]),
        $sched(5, 'E on, reaches nothing', 1, 'approved', 1, ['scope_type' => 'device', 'scope_id' => 99]),
        $sched(6, 'F its script is not approved', 0, 'approved', 2),
        $sched(7, 'G rejected', 0, 'rejected'),
        $sched(8, 'H its script is an assistant draft', 0, 'approved', 3),
        $sched(9, '', 0, 'approved', 1, ['scope_type' => 'group', 'scope_id' => 5]),
        $sched(10, 'I never approved, and its script was rejected', 1, 'unreviewed', 4),
        $sched(11, 'J approved, but its script was rejected', 0, 'approved', 4),
    ],
    'automations' => [
        $fix(1, 'M on and approved', 1, 'approved'),
        $fix(2, 'N safety record unreadable', 1, 'approved', ['v2_storage_unavailable' => 1]),
        $fix(3, 'O no longer matches', 0, 'approved', ['v2_policy' => $policy, 'contract_ok' => 0]),
        $fix(4, 'P checks its result', 0, 'approved', ['v2_policy' => $policy, 'contract_ok' => 1, 'match_severity' => 'any']),
        $fix(5, 'Q approval unreadable', 0, 'storage_unavailable', ['match_rule' => '', 'cooldown_min' => 0, 'max_per_day' => 0]),
    ],
    'templates' => [['key' => 'clear_temp', 'name' => 'Clear temp files', 'desc' => 'Already saved.', 'language' => 'powershell', 'body' => 'x'],
                    ['key' => 'flush_dns', 'name' => 'Flush DNS cache', 'desc' => 'Not saved yet.', 'language' => 'powershell', 'body' => 'x']],
    'runs' => [
        ['created_at' => '2026-11-10 08:00:00', 'alert_id' => 1, 'job_id' => 11, 'automation_name' => 'M on and approved', 'device' => 'FRONT-DESK', 'rule_key' => 'disk_pct:C:', 'severity' => 'warning', 'job_status' => 'done'],
        ['created_at' => '2026-11-10 07:00:00', 'alert_id' => 2, 'job_id' => 12, 'automation_name' => 'M on and approved', 'device' => 'FRONT-DESK', 'rule_key' => 'disk_pct:C:', 'severity' => 'warning', 'job_status' => 'done'],
        ['created_at' => '2026-11-10 06:00:00', 'alert_id' => 3, 'job_id' => 13, 'automation_name' => 'M on and approved', 'device' => 'FRONT-DESK', 'rule_key' => 'disk_pct:C:', 'severity' => 'warning', 'job_status' => 'running'],
        ['created_at' => '2026-11-10 05:00:00', 'alert_id' => 4, 'job_id' => 14, 'automation_name' => 'M on and approved', 'device' => 'FRONT-DESK', 'rule_key' => 'disk_pct:C:', 'severity' => 'warning', 'job_status' => 'done'],
        ['created_at' => '2026-11-10 04:00:00', 'alert_id' => 5, 'job_id' => 15, 'automation_name' => 'M on and approved', 'device' => 'FRONT-DESK', 'rule_key' => 'disk_pct:C:', 'severity' => 'warning', 'job_status' => 'error'],
        ['created_at' => '2026-11-10 03:00:00', 'alert_id' => 6, 'job_id' => null, 'automation_name' => 'M on and approved', 'device' => 'FRONT-DESK', 'rule_key' => null, 'severity' => null, 'job_status' => null],
    ],
    'outcomes' => [11 => 'healed', 12 => 'not_healed', 13 => 'verification_pending'],
    'guide' => null,
];
/** @param array<string,mixed> $get */
$run = static function (array $get = [], array $change = [], ?array $post = null) use ($root, $fx): array {
    $arg = json_encode(['get' => $get, 'fx' => $change + $fx, 'post' => $post], JSON_THROW_ON_ERROR);
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    fwrite($pipes[0], $arg); fclose($pipes[0]); $html = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    if ($err !== '' || !str_contains($html, '__TEST_STATE__')) throw new RuntimeException('Page failed: ' . $err . substr($html, -600));
    [$html, $state] = explode('__TEST_STATE__', $html, 2);
    if (preg_match('/(Warning|Notice|Deprecated|Fatal error)<\/b>:|^(Warning|Notice|Deprecated|Fatal error): /m', $html, $m) === 1) throw new RuntimeException('The page printed a PHP message: ' . $m[0]);
    $state = json_decode($state, true, 32, JSON_THROW_ON_ERROR);
    if ($post !== null) {
        if (trim($html) !== '' || $state['footer_calls'] !== 0) throw new RuntimeException('The POST rendered a page before redirecting');
        return $state;
    }
    // Every render ends by closing the page: without the footer call the page has no </main>, no app.js and
    // no </body>. The script block is the last thing the page itself prints.
    if (($state['footer_calls'] ?? 0) !== 1) throw new RuntimeException('The page did not call layout_footer() exactly once (' . (int)($state['footer_calls'] ?? 0) . ')');
    if (preg_match('/<\/script>\s*$/', $html) !== 1) throw new RuntimeException('The page printed something after its script block');
    return ['html' => $html] + $state;
};
/** One row of the list, by its anchor. */
$row = static function (string $html, string $anchor): string {
    if (preg_match('/<tr id="' . preg_quote($anchor, '/') . '">.*?<\/tr>/s', $html, $m) !== 1) throw new RuntimeException("No row $anchor on the page");
    return $m[0];
};
/** The status tag of a row and the line under it. */
$status = static function (string $rowHtml): array {
    if (preg_match('/<td><span class="tag( [a-z-]+)?">([^<]+)<\/span>(?:<span class="fx-sub">([^<]*)<\/span>)?<\/td>/', $rowHtml, $m) !== 1) throw new RuntimeException('No status in: ' . substr($rowHtml, 0, 200));
    return ['cls' => trim($m[1] ?? ''), 'label' => html_entity_decode($m[2], ENT_QUOTES), 'why' => html_entity_decode($m[3] ?? '', ENT_QUOTES)];
};
/** Every form in a piece of the page, as its hidden fields plus the text of its button. */
$forms = static function (string $html): array {
    preg_match_all('/<form method="post"[^>]*>(.*?)<\/form>/s', $html, $m, PREG_SET_ORDER);
    return array_map(static function (array $f): array {
        preg_match_all('/<input type="hidden" name="([a-z_]+)"(?: id="[a-z-]+")? value="([^"]*)">/', $f[1], $x, PREG_SET_ORDER);
        $out = ['confirm' => str_contains($f[0], ' data-confirm="Turn this ') && str_contains($f[0], ' data-confirm-ok="Turn on"'), 'button' => preg_match('/<button[^>]*>([^<]+)<\/button>/', $f[1], $b) === 1 ? $b[1] : ''];
        foreach ($x as [, $name, $value]) $out[$name] = $value;
        return $out;
    }, $m);
};
$shown = static function (string $html): array {
    preg_match_all('/<div class="fx-panel" data-tab-panel="([a-z]+)"( hidden)?>/', $html, $m, PREG_SET_ORDER);
    return ['all' => array_column($m, 1), 'on' => array_values(array_map(static fn (array $p): string => $p[1], array_filter($m, static fn (array $p): bool => ($p[2] ?? '') === '')))];
};
$isOpen = static fn (string $html, string $id): bool => preg_match('/<details class="[^"]*" id="' . $id . '"[^>]* open>|<details class="[^"]*" id="' . $id . '" open>/', $html) === 1;

/* ── The list: one status per row, and the buttons that go with it ───────────────────────────── */
$r = $run();
$h = $r['html'];
fixes_check($r['title'] === 'Scripts and fixes' && str_contains($h, '<h1>Scripts and fixes</h1>'), 'The page keeps its name');
fixes_check($shown($h) === ['all' => ['runs', 'library', 'activity', 'safety'], 'on' => ['runs']], 'All four tabs are in the page and "Runs by itself" is the one showing');
fixes_check(preg_match('/<a class="seg-btn is-on" href="automation\.php" data-tab="runs" aria-current="page">Runs by itself<\/a>/', $h) === 1, 'The first tab is the one showing');
fixes_check(preg_match('/data-tab="library">Fix library<\/a>/', $h) === 1 && !preg_match('~<nav class="seg mp-tabs[^"]*"[^>]*>.*?<small>.*?</nav>~s', $h),
    'The row carries no counts: it is the same row on every page of Scripts and fixes');
fixes_check(substr_count($h, '<tr id="schedule-') === 11 && substr_count($h, '<tr id="automation-') === 5, 'Every scheduled task and every alert-triggered fix is one row of the one list');
fixes_check(strpos($h, 'id="schedule-9"') < strpos($h, 'id="schedule-1"') && strpos($h, 'id="schedule-1"') < strpos($h, 'id="automation-1"') && strpos($h, 'id="automation-1"') < strpos($h, 'id="automation-5"'),
    'The rows are in order of name, tasks and fixes together');

$expect = [
    'schedule-1'   => ['On', 'tag-st-resolved', '', ['Turn off', 'Delete'], false],
    'schedule-2'   => ['Off', '', '', ['Turn on', 'Delete'], false],
    'schedule-3'   => ['Waiting for approval', 'tag-st-acked', 'Nobody has approved this version yet.', ['Delete'], true],
    'schedule-4'   => ['Waiting for approval', 'tag-st-acked', 'It changed after it was approved. It is switched on, but it will not run until then.', ['Turn off', 'Delete'], true],
    'schedule-5'   => ['Cannot run', 'tag-st-open', 'It applies to no computer: the ones it was aimed at are archived or gone. It is switched on.', ['Turn off', 'Delete'], false],
    'schedule-6'   => ['Waiting for approval', 'tag-st-acked', 'Its script is not approved yet.', ['Delete'], true],
    'schedule-7'   => ['Rejected', 'tag-st-open', 'This version was rejected.', ['Delete'], true],
    'schedule-8'   => ['Waiting for approval', 'tag-st-acked', 'Its script was drafted by the assistant and has not passed its own review yet.', ['Delete'], true],
    'schedule-9'   => ['Off', '', '', ['Turn on', 'Delete'], false],
    'schedule-10'  => ['Rejected', 'tag-st-open', 'Its script was rejected. It is switched on, but it will not run.', ['Turn off', 'Delete'], true],
    'schedule-11'  => ['Rejected', 'tag-st-open', 'Its script was rejected.', ['Delete'], true],
    'automation-1' => ['On', 'tag-st-resolved', '', ['Turn off', 'Delete'], false],
    'automation-2' => ['Cannot run', 'tag-st-open', 'Its safety record could not be read. It is switched on, but it will not run.', ['Turn off', 'Delete'], false],
    'automation-3' => ['Cannot run', 'tag-st-open', 'Synthetic reason for script 1. Synthetic way out.', ['Delete'], false],
    'automation-4' => ['Off', '', '', ['Turn on', 'Delete'], false],
    'automation-5' => ['Cannot run', 'tag-st-open', 'Its approval record could not be read.', ['Delete'], false],
];
foreach ($expect as $anchor => [$label, $cls, $why, $buttons, $review]) {
    $tr = $row($h, $anchor);
    $st = $status($tr);
    fixes_check($st === ['cls' => $cls, 'label' => $label, 'why' => $why], "$anchor reads \"$label\": " . json_encode($st));
    fixes_check(substr_count($tr, '<span class="tag') === 1, "$anchor has one status tag, not several");
    $f = $forms($tr);
    fixes_check(array_column($f, 'button') === $buttons, "$anchor offers exactly: " . implode(', ', $buttons) . ' (found ' . implode(', ', array_column($f, 'button')) . ')');
    [$kind, $id] = explode('-', $anchor);
    foreach ($f as $form) {
        fixes_check(($form['csrf'] ?? '') === 'synthetic-csrf' && ($form['id'] ?? '') === $id && str_starts_with((string)($form['action'] ?? ''), $kind . '_'), "$anchor: each form posts csrf, its own id and its own kind of action");
        if ($form['button'] === 'Turn on')  fixes_check($form['on'] === '1' && $form['confirm'] && $form['action'] === $kind . '_toggle', "$anchor: Turn on posts on=1 and asks first");
        if ($form['button'] === 'Turn off') fixes_check($form['on'] === '0' && !$form['confirm'] && $form['action'] === $kind . '_toggle', "$anchor: Turn off posts on=0 and never asks");
        if ($form['button'] === 'Delete')   fixes_check($form['action'] === $kind . '_delete' && !isset($form['on']), "$anchor: Delete posts its own action");
    }
    $link = 'href="automation_approvals.php?focus=' . $anchor . '#' . $anchor . '">Review</a>';
    fixes_check(str_contains($tr, $link) === $review, "$anchor " . ($review ? 'links to its own review' : 'has no Review link'));
    fixes_check(preg_match('/onclick="edit(Sched|Auto)\(/', $tr) === 1, "$anchor keeps its Edit button");
}
fixes_check(str_contains($row($h, 'automation-2'), ' disabled title="Its safety record could not be read, so it cannot be edited."'), 'A fix whose safety record is unreadable cannot be edited');
fixes_check(!str_contains($h, 'name="is_enabled"') && !str_contains($h, 'type="checkbox"'), 'No form on the page can carry an on/off value of its own');

// what each row says about itself
fixes_check(str_contains($row($h, 'schedule-1'), '<td><b>A on and approved</b><span class="fx-sub">Scheduled task. Runs the script “Clear temp files”.</span></td>'), 'A row names what it is and the script it runs');
fixes_check(str_contains($row($h, 'schedule-9'), '<td><b>#9</b>'), 'A task with no name is shown by its number');
fixes_check(str_contains($row($h, 'schedule-1'), 'Every day at 02:00 UTC <span class="muted" data-local-time="02:00"></span>') && str_contains($row($h, 'schedule-1'), 'Last ran <span data-utc="2026-11-09 02:00">some time ago</span>'),
    'A daily task says when it runs, with room for the reader\'s own time, and when it last ran');
fixes_check(str_contains($row($h, 'schedule-2'), 'Every Sunday at 03:00 UTC <span class="muted" data-local-time="03:00" data-local-dow="0"></span>') && str_contains($row($h, 'schedule-2'), 'Has not run yet'), 'A weekly task names its day');
fixes_check(str_contains($row($h, 'schedule-4'), '<td>Every 30 minutes') && !str_contains($row($h, 'schedule-4'), 'data-local-time'), 'An interval task says how often');
fixes_check(str_contains($row($h, 'schedule-1'), '<td>Client: Harbor &lt;b&gt;Dental&lt;/b&gt;</td>') && str_contains($row($h, 'schedule-5'), '<td>Computer: FRONT-DESK</td>')
    && str_contains($row($h, 'schedule-9'), '<td>Group: Kiosks</td>') && str_contains($row($h, 'automation-1'), '<td>All computers</td>'), 'Where it applies is named, escaped, and a single computer is called a computer');
fixes_check(str_contains($row($h, 'automation-1'), 'When an alert whose name contains “disk_pct:C:” opens (warning only)'), 'A fix that matches part of a name says so, with its severity');
fixes_check(preg_match('/<td>When the alert “disk_pct:C:” opens\s+<details class="fx-limits">/u', $row($h, 'automation-4')) === 1, 'A fix for one exact alert says so, with no severity when it takes any');
fixes_check(str_contains($row($h, 'automation-5'), '<td>When any alert opens'), 'A fix with no condition says it runs on any alert');
$limits = static fn (string $tr): string => preg_match('/<details class="fx-limits"><summary>Safety limits<\/summary>(.*?)<\/details>/s', $tr, $m) === 1 ? trim((string)preg_replace('/\s+/', ' ', $m[1])) : '';
fixes_check($limits($row($h, 'automation-1')) === 'At most once every 240 minutes on each computer, and 2 times a day in total. It does not check afterwards whether the alert cleared.', 'The limits of a fix that does not check its result: ' . $limits($row($h, 'automation-1')));
fixes_check($limits($row($h, 'automation-4')) === 'At most once every 240 minutes on each computer, and 2 times a day in total. Checks within 15 minutes that the alert cleared. Stops after 3 failures in 60 minutes. At most 20 runs an hour across all your computers. Only runs on a computer seen in the last 10 minutes.',
    'The limits of a fix that checks its result: ' . $limits($row($h, 'automation-4')));
fixes_check($limits($row($h, 'automation-5')) === 'No wait between runs on a computer. It does not check afterwards whether the alert cleared.', 'A fix with no limits says so');
fixes_check($limits($row($h, 'automation-2')) === 'At most once every 240 minutes on each computer, and 2 times a day in total.', 'With its safety record unreadable the page claims nothing about the result check');

/* ── The callouts ─────────────────────────────────────────────────────────────────────────────── */
fixes_check(!str_contains($h, 'paused on this Milepost server'), 'With both server switches on there is no "paused" callout');
fixes_check(str_contains($h, '<strong>4 scheduled tasks and alert-triggered fixes are waiting for approval.</strong>') && str_contains($h, '<a class="btn-ghost" href="automation_approvals.php">Review approvals</a>'),
    'The approval callout counts the rows that read "Waiting for approval" and links to the Approvals page');
fixes_check(substr_count($h, 'href="automation_approvals.php"') === 2 && !str_contains($h, 'href="automation_approvals.php">Approvals</a></div>')
    && !str_contains($h, '<a class="btn-ghost" href="automation_approvals.php">Approvals</a>'),
    'An administrator meets Approvals twice at most: the waiting callout and its tab, not also a head button');
$off = $run([], ['gates' => ['event' => false, 'sched' => false]])['html'];
fixes_check(str_contains($off, '<strong>Scheduled tasks and alert-triggered fixes are paused on this Milepost server.</strong>')
    && str_contains($off, 'You can prepare them here. They start running when your administrator turns them on.')
    && str_contains($off, '<a class="btn-ghost" href="automation.php?tab=safety#sec-switches" data-open="sec-switches">Administrator details</a>'), 'With both switches off the callout says so and leads to the details');
fixes_check($status($row($off, 'schedule-1')) === ['cls' => 'tag-st-acked', 'label' => 'Paused by server setting', 'why' => 'It is switched on. It starts running when your administrator turns scheduled tasks on.'], 'A task that is on and approved reads "Paused by server setting"');
fixes_check($status($row($off, 'automation-1')) === ['cls' => 'tag-st-acked', 'label' => 'Paused by server setting', 'why' => 'It is switched on. It starts running when your administrator turns alert-triggered fixes on.'], 'So does a fix');
fixes_check($status($row($off, 'schedule-2'))['label'] === 'Off' && $status($row($off, 'schedule-3'))['label'] === 'Waiting for approval' && $status($row($off, 'schedule-5'))['label'] === 'Cannot run',
    'A switch that is off changes only the rows it alone holds up');
fixes_check(array_column($forms($row($off, 'schedule-1')), 'button') === ['Turn off', 'Delete'], 'Turning off is still offered while the server switch is off');
$one = $run([], ['gates' => ['event' => true, 'sched' => false]])['html'];
fixes_check(str_contains($one, '<strong>Scheduled tasks are paused on this Milepost server.</strong>') && $status($row($one, 'automation-1'))['label'] === 'On', 'With one switch off the callout names that one only');
$one = $run([], ['gates' => ['event' => false, 'sched' => true]])['html'];
fixes_check(str_contains($one, '<strong>Alert-triggered fixes are paused on this Milepost server.</strong>') && $status($row($one, 'schedule-1'))['label'] === 'On', 'and the same the other way round');
$single = $run([], ['schedules' => [$sched(3, 'C off, never approved', 0, 'unreviewed')], 'automations' => []])['html'];
fixes_check(str_contains($single, '<strong>1 scheduled task or alert-triggered fix is waiting for approval.</strong>'), 'One waiting item is counted in the singular');

/* ── A technician sees everything and can change nothing ──────────────────────────────────────── */
$t = $run(['new' => 'schedule', 'edit' => '1'], ['role' => 'tech'])['html'];
fixes_check(!str_contains($t, '<form') && !str_contains($t, '<button class="btn-sm') && !str_contains($t, 'onclick="edit'), 'A technician gets no form and no row button');
fixes_check(str_contains($t, 'href="help.php#mp-scripts-and-fixes"') && str_contains($h, 'href="help.php#mp-scripts-and-fixes"'),
    'Technicians and administrators can open the Scripts and fixes guide from the page');
fixes_check(!str_contains($t, 'New scheduled task') && !str_contains($t, 'href="automation_approvals.php') && !str_contains($t, 'href="script_catalog.php"') && !str_contains($t, 'id="source-nav"'),
    'and no "New" button, no link to the Approvals page, no import');
fixes_check(substr_count($t, '<tr id="schedule-') === 11 && $status($row($t, 'schedule-3'))['label'] === 'Waiting for approval' && substr_count($t, '<td class="fx-actions"></td>') >= 16,
    'The rows and their statuses are the same, with an empty button cell');
fixes_check(str_contains($t, 'waiting for approval.</strong>') && !str_contains($t, 'Review approvals'), 'The approval callout is shown without a button');
fixes_check($shown($t)['on'] === ['runs'] && !$isOpen($t, 'sec-sched'), 'A "new" or "edit" address opens nothing for a technician');

/* ── Tabs, anchors, and the forms behind the "New" buttons ────────────────────────────────────── */
foreach (['sec-runs', 'sec-sched', 'sec-auto', 'sec-scripts', 'sec-playbooks', 'sec-activity', 'sec-safety', 'sec-switches', 'sec-readiness', 'sched-form', 'auto-form', 'sched-adv', 'auto-adv', 'script-form'] as $id) {
    fixes_check(substr_count($h, ' id="' . $id . '"') === 1, "The page has one #$id");
}
fixes_check(!$isOpen($h, 'sec-sched') && !$isOpen($h, 'sec-auto') && $isOpen($h, 'sec-scripts') && $isOpen($h, 'sec-playbooks') && $isOpen($h, 'sec-activity'), 'The two forms start closed; what a tab is for starts open');
fixes_check(substr_count($h, 'class="mp-collapse') + substr_count($h, ' mp-collapse"') >= 7, 'The sections keep the class mp-collapse');
foreach (['library' => 'library', 'activity' => 'activity', 'safety' => 'safety', 'nonsense' => 'runs', '' => 'runs'] as $ask => $want) {
    $x = $run($ask === '' ? [] : ['tab' => $ask])['html'];
    fixes_check($shown($x)['on'] === [$want] && preg_match('/<a class="seg-btn is-on" href="[^"]*" data-tab="' . $want . '" aria-current="page">/', $x) === 1 && substr_count($x, 'aria-current="page"') === 1, "?tab=$ask shows the $want tab and marks it");
}
$x = $run(['tab' => 'safety'])['html'];
fixes_check($isOpen($x, 'sec-switches') && $isOpen($x, 'sec-readiness'), 'On the Safety checks tab the switches and the readiness tables are open');
$x = $run(['tab' => 'library', 'new' => 'schedule'])['html'];
fixes_check($shown($x)['on'] === ['runs'] && $isOpen($x, 'sec-sched') && !$isOpen($x, 'sec-auto'), '"New scheduled task" shows the first tab with its form open, whatever tab was asked for');
$x = $run(['new' => 'fix'])['html'];
fixes_check($shown($x)['on'] === ['runs'] && $isOpen($x, 'sec-auto') && !$isOpen($x, 'sec-sched'), '"New alert-triggered fix" opens its form');
$x = $run(['new' => 'script'])['html'];
fixes_check($shown($x)['on'] === ['library'] && $isOpen($x, 'script-form') && str_contains($x, '<summary>Add a script</summary>'), '"New script" shows the library with the script form open');
$x = $run(['edit' => '2'])['html'];
fixes_check($shown($x)['on'] === ['library'] && $isOpen($x, 'script-form') && str_contains($x, '<summary>Change this script</summary>') && str_contains($x, '<input name="name" value="Draft fix"'), 'Editing a script shows the library with that script in the form');
$x = $run(['guide_schedule' => '2'])['html'];
fixes_check($shown($x)['on'] === ['runs'] && $isOpen($x, 'sec-sched') && str_contains($x, '<option value="2" selected>Draft fix</option>') && str_contains($x, 'id="sc-name" value="Draft fix"'), 'The guide\'s schedule step lands on the open form with the script picked');
$x = $run(['guide_automation' => '2'])['html'];
fixes_check($shown($x)['on'] === ['runs'] && $isOpen($x, 'sec-auto') && str_contains($x, 'id="au-name" value="Draft fix"'), 'The guide\'s alert step lands on the open form');
$x = $run(['tab' => 'activity', 'focus' => 'schedule-2'])['html'];
fixes_check($shown($x)['on'] === ['runs'] && str_contains($row($x, 'schedule-2'), '<button class="btn-sm btn-ghost mp-btn-highlight">Turn on</button>'), 'A link to a row shows the first tab and marks that row\'s Turn on button');
fixes_check(str_contains($h, 'href="automation.php?new=schedule#sec-sched" data-open="sec-sched" data-new="sc">New scheduled task</a>')
    && str_contains($h, 'href="automation.php?new=fix#sec-auto" data-open="sec-auto" data-new="au">New alert-triggered fix</a>')
    && str_contains($h, 'href="automation.php?tab=library&amp;new=script#script-form" data-open="script-form">New script</a>'), 'The three "New" buttons work with and without script');
fixes_check(!str_contains($h, 'Advanced:'), 'No form sits behind a fold called "Advanced"');
$names = static function (string $html, string $formId): array {
    preg_match('/<form method="post" class="rule-editor" style="margin-top:10px" id="' . $formId . '">(.*?)<\/form>/s', $html, $m);
    preg_match_all('/ name="([a-z_]+)"/', $m[1] ?? '', $n);
    return $n[1];
};
fixes_check($names($h, 'sched-form') === ['csrf', 'action', 'id', 'script_id', 'name', 'scope_type', 'scope_id', 'recurrence', 'at_time', 'dow', 'interval_min'], 'The schedule form posts the fields it always posted: ' . implode(',', $names($h, 'sched-form')));
fixes_check($names($h, 'auto-form') === ['csrf', 'action', 'id', 'name', 'automation_mode', 'match_rule_key', 'match_rule', 'match_severity', 'script_id', 'scope_type', 'scope_id', 'cooldown_min', 'max_per_day'],
    'The alert-triggered fix form posts the fields it always posted: ' . implode(',', $names($h, 'auto-form')));
fixes_check(str_contains($h, '<input type="hidden" name="action" value="schedule_save">') && str_contains($h, '<input type="hidden" name="action" value="automation_save">') && str_contains($h, '<input type="hidden" name="action" value="script_save">'), 'The three save actions are unchanged');
$autoSrc = (string)file_get_contents(__DIR__ . '/../public/automation.php');
fixes_check(str_contains($autoSrc, '$enableConfirm = static fn(string $kind): string => \' data-confirm="\'') && str_contains($autoSrc, 'It can run a saved script as SYSTEM (full administrator rights) on every computer in its scope'), 'Turning something on still asks first (the in-page dialog), in the same words');
fixes_check(!str_contains($h, 'confirmEnable(') && !preg_match('/onsubmit="return confirm/', $h), 'No browser confirm box is left on the page');

/* ── The fix library ──────────────────────────────────────────────────────────────────────────── */
$lib = substr($h, (int)strpos($h, 'data-tab-panel="library"'), (int)strpos($h, 'data-tab-panel="activity"') - (int)strpos($h, 'data-tab-panel="library"'));
fixes_check(str_contains($lib, '<nav id="source-nav" data-source="yours"></nav>') && str_contains($lib, '<a class="btn-ghost" href="script_catalog.php">Import built-in scripts</a>'), 'An administrator still has the library\'s other sources and the import');
fixes_check(substr_count($lib, '#sec-sched">Schedule</a>') === 4 && str_contains($lib, 'href="automation.php?guide_schedule=2#sec-sched">Schedule</a>') && str_contains($lib, 'href="automation.php?edit=2#script-form">Edit</a>'), 'Each saved script can be scheduled or edited from its row');
fixes_check(str_contains($lib, '>Bash</td>') && str_contains($lib, '>Command Prompt</td>') && str_contains($lib, '>PowerShell</td>'), 'A script\'s type is written out');
fixes_check(preg_match('/<b>Draft fix<\/b> <a href="automation_approvals\.php\?focus=script-2#script-2"[^>]*><span class="tag tag-st-acked"[^>]*>Not reviewed<\/span><\/a>/', $lib) === 1
    && preg_match('/<b>Clear temp files<\/b> <span class="tag tag-st-resolved"[^>]*>Approved<\/span>/', $lib) === 1, 'A saved script shows its approval, and one that needs it links to its review');
$ready = $forms(substr($lib, (int)strpos($lib, 'id="sec-playbooks"')));
fixes_check(count($ready) === 1 && $ready[0]['action'] === 'playbook_add' && $ready[0]['key'] === 'flush_dns' && $ready[0]['button'] === 'Use this fix' && str_contains($lib, 'In your library ✓'),
    'A ready-made fix that is not saved yet offers "Use this fix"; one that is saved says so');
$none = $run(['tab' => 'library'], ['scripts' => [], 'schedules' => [], 'automations' => []])['html'];
fixes_check(str_contains($none, '<b>No saved scripts yet</b>') && !str_contains($none, 'id="sched-form"') && substr_count($none, 'Save a script in the <a href="automation.php?tab=library" data-open="sec-scripts">Fix library</a> first.') === 2,
    'With no saved script the two forms say what to do first');

/* ── Nothing runs by itself yet ───────────────────────────────────────────────────────────────── */
$empty = $run([], ['schedules' => [], 'automations' => []])['html'];
fixes_check(str_contains($empty, '<b>Nothing runs by itself yet</b><span>Pick a ready-made fix and choose when it should run.</span>')
    && str_contains($empty, '<a class="btn-primary" href="automation.php?tab=library#sec-playbooks" data-open="sec-playbooks">Browse ready-made fixes</a>')
    && !str_contains($empty, 'fs-runs') && !str_contains($empty, 'waiting for approval'), 'An empty list says so and points at the ready-made fixes');

/* ── Activity ─────────────────────────────────────────────────────────────────────────────────── */
$act = substr($h, (int)strpos($h, 'data-tab-panel="activity"'), (int)strpos($h, 'data-tab-panel="safety"') - (int)strpos($h, 'data-tab-panel="activity"'));
preg_match_all('/<td><span class="tag( [a-z-]+)?">([^<]+)<\/span>(?: <span class="muted small">(Job #\d+)<\/span>)?/', $act, $m, PREG_SET_ORDER);
$results = array_map(static fn (array $x): array => [$x[2], trim($x[1]), $x[3] ?? ''], $m);
fixes_check($results === [['Fixed', 'tag-st-resolved', 'Job #11'], ['Not fixed', 'tag-st-open', 'Job #12'], ['Checking', 'tag-st-acked', 'Job #13'],
                          ['Ran, result not checked', '', 'Job #14'], ['Failed', 'tag-st-open', 'Job #15'], ['No job was sent', '', '']], 'Each run has one result tag: ' . json_encode($results));
$unread = $run(['tab' => 'activity'], ['outcomes' => null])['html'];
fixes_check(substr_count($unread, '<span class="tag">Result unknown</span>') === 5 && substr_count($unread, 'The result could not be read. A finished job does not prove the alert cleared.') === 5 && !str_contains($unread, '>Fixed<'),
    'When the results cannot be read no run is called fixed');
$quiet = $run(['tab' => 'activity'], ['runs' => []])['html'];
fixes_check(str_contains($quiet, '<b>No alert-triggered fix has run yet</b>'), 'With no runs the tab says so');

/* ── Safety checks ────────────────────────────────────────────────────────────────────────────── */
$safe = substr($h, (int)strpos($h, 'data-tab-panel="safety"'));
foreach (['automation_review.php' => 'Safety review', 'script_audit.php' => 'Script audit', 'automation_closeout.php' => 'Playbooks &amp; activity'] as $href => $label) {
    fixes_check(preg_match('/<li><a href="' . preg_quote($href, '/') . '">' . $label . '<\/a><span>[^<]{20,}<\/span><\/li>/', $safe) === 1, "The Safety checks tab links to $href with one sentence");
}
fixes_check(str_contains($safe, 'Alert-triggered fixes: master switch is ON.') && str_contains($safe, 'Scheduled tasks: master switch is ON.') && str_contains($safe, 'Saving never turns anything on.'), 'The explanation of the switches is kept, whole');
fixes_check(str_contains($safe, 'Synthetic summary.') && str_contains($safe, '<code>automation.scheduled_enabled</code>') && str_contains($safe, 'Approval coverage for current versions'), 'The readiness tables are kept, with the setting names for an administrator');
fixes_check(!str_contains($run(['tab' => 'safety'], ['role' => 'tech'])['html'], '<code>automation.scheduled_enabled</code>'), 'A technician is not shown the setting names');

/* ── The Setting-up card ──────────────────────────────────────────────────────────────────────── */
$step = ['done' => false, 'name' => 'Clear temp files', 'step' => 2, 'total' => 4, 'text' => 'Put it on a timer.', 'detail' => 'It saves turned off.', 'href' => 'automation.php?guide_schedule=1#sec-sched', 'cta' => 'Open Scheduled tasks', 'target' => '#sec-sched'];
$g = $run([], ['guide' => $step])['html'];
fixes_check(str_contains($g, '<section class="card mp-guide" id="mp-guide" data-target="#sec-sched">') && str_contains($g, '<h3>Setting up "Clear temp files" — step 2 of 4</h3>') && str_contains($g, 'Stop guiding me'), 'The card names the step, in words');
$g = $run([], ['guide' => ['done' => true] + $step])['html'];
fixes_check(str_contains($g, '<section class="card mp-guide is-done" id="mp-guide"') && str_contains($g, '<h3>All set!</h3>') && !str_contains($g, 'Stop guiding me'), 'and says when it is done');
fixes_check(preg_match('/🧭|🎉|📄|⏰|🩹/u', $g . $h . $empty . $none) === 0 && !str_contains($g, 'style="border:1px solid'), 'No emoji and no inline border');
fixes_check(!str_contains($run([], ['guide' => $step, 'role' => 'tech'])['html'], 'id="mp-guide"'), 'A technician is not walked through a set-up');

/* ── Words: nothing a technician would have to look up, in the three working tabs ─────────────── */
$working = strip_tags(substr($h, (int)strpos($h, '<div class="page-head">'), (int)strpos($h, 'data-tab-panel="safety"') - (int)strpos($h, '<div class="page-head">')));
foreach (['v2', 'legacy', 'healed', 'tenant', 'circuit', 'catalog', 'dispatch', 'device', 'endpoint', 'fingerprint', 'master switch', 'substring', 'outcome-verified'] as $word) {
    fixes_check(preg_match('/\b' . preg_quote($word, '/') . '/i', $working) === 0, "The working tabs do not say \"$word\"");
}

$schedules = $fx['schedules'];
$automations = $fx['automations'];
$schedules[0]['standing_approval'] = ['item' => 'person', 'script' => 'standing'];
$automations[0]['v2_policy'] = $policy;
$automations[0]['contract_ok'] = 1;
$automations[0]['standing_approval'] = ['item' => 'standing', 'script' => 'person'];
$withdrawn = 'It is switched on. The built-in scripts policy no longer covers it, so it will not run. Turn it off before approving it here.';
$automations[2]['is_enabled'] = 1;
$automations[3]['is_enabled'] = 1;
$automations[3]['state'] = 'unreviewed';
$automations[3]['policy_note'] = $withdrawn;
$mixed = $run([], ['schedules' => $schedules, 'automations' => $automations])['html'];
fixes_check($status($row($mixed, 'schedule-1'))['why'] === 'Approved by the built-in scripts policy (script only).', 'A personally approved schedule identifies its covered script');
fixes_check($status($row($mixed, 'automation-1'))['why'] === 'Approved by the built-in scripts policy (fix only).', 'A covered fix identifies the policy on the fix alone');
fixes_check($status($row($mixed, 'schedule-2'))['why'] === '', 'A personal approval has no policy attribution');
fixes_check($status($row($mixed, 'automation-4'))['why'] === $withdrawn, 'A switched-on fix displays the supplied withdrawal guidance');
fixes_check($status($row($mixed, 'automation-3'))['why'] === 'Synthetic reason for script 1. It is switched on, but it will not run. Synthetic way out.', 'A switched-on fix that cannot run ends on what to do about it');

/* ── An old built-in fix that has run cannot be deleted, turned on or approved: the list leaves it out and says so ── */
$old = static fn (int $id, int $on): array => $fix($id, "Old fix $id", $on, 'malformed', ['v2_policy' => $policy, 'contract_ok' => 0, 'old_builtin' => 1]);
$withOld = [...$fx['automations'], $old(6, 0), $old(7, 0), $old(8, 1), $old(9, 0)];
$oldPage = $run([], ['automations' => $withOld, 'ran' => [1, 6, 7, 8]])['html'];
fixes_check(!str_contains($oldPage, 'automation-6') && !str_contains($oldPage, 'Old fix 6') && !str_contains($oldPage, 'automation-7'), 'An old built-in fix that is off and has run is not on the page');
fixes_check(str_contains($oldPage, '<p class="muted small">2 old built-in fixes are not listed. Milepost no longer runs them by itself, and keeps them only for their run history.</p>'), 'and the list says how many it leaves out, and why');
fixes_check($status($row($oldPage, 'automation-8'))['why'] === 'Synthetic reason for script 1. It is switched on, but it will not run. Synthetic way out after a run.', 'One that is still on stays, and says what to do now that it has run');
fixes_check(array_column($forms($row($oldPage, 'automation-8')), 'button') === ['Turn off', 'Delete'], 'and can be turned off');
fixes_check($status($row($oldPage, 'automation-9'))['why'] === 'Synthetic reason for script 1. Synthetic way out.', 'One that never ran stays, because it can be deleted');
fixes_check($status($row($oldPage, 'automation-1'))['label'] === 'On', 'A working fix that has run stays');
$oneOld = $run([], ['automations' => [$old(6, 0)], 'schedules' => [], 'ran' => [6]])['html'];
fixes_check(str_contains($oneOld, '<b>Nothing runs by itself yet</b>') && str_contains($oneOld, '<p class="muted small">1 old built-in fix is not listed. Milepost no longer runs it by itself, and keeps it only for its run history.</p>'), 'With nothing else on the list the page says so, and still names what it leaves out');
fixes_check(!str_contains($h, 'not listed'), 'With no old fix there is no such line');

$priorNote = 'A person rejected an earlier version, so the built-in scripts policy does not apply. Approve the current version to use it.';
$scripts = $fx['scripts'];
$scripts[0]['state'] = 'stale';
$scripts[0]['policy_note'] = $priorNote;
$automations[0]['state'] = 'unreviewed';
$automations[0]['policy_note'] = $priorNote;
unset($automations[0]['standing_approval']);
$blocked = $run(['tab'=>'library'], ['scripts'=>$scripts, 'automations'=>$automations])['html'];
fixes_check(str_contains($blocked, 'focus=script-1#script-1') && str_contains($blocked, '<br><small>' . $priorNote . '</small>'),
    'the script library shows why standing approval cannot apply');
$statusAfterRejection = $status($row($blocked, 'automation-1'));
fixes_check($statusAfterRejection['label'] === 'Waiting for approval' && $statusAfterRejection['why'] === $priorNote,
    'the exact-profile fix stays waiting and explains the earlier rejection');

foreach (['automation', 'schedule'] as $kind) {
    $post = ['csrf' => 'synthetic-csrf', 'action' => $kind . '_toggle', 'id' => 2, 'on' => 1];
    $change = ['ok' => true, 'changed' => true];
    $proof = ['item' => $kind === 'schedule' ? 'person' : 'standing', 'script' => 'standing', 'revision' => 8];
    $audit = [7, null, $kind . '_toggle', $kind . '#2 enabled'];
    $personal = $run([], ['toggle_result' => $change], $post);
    fixes_check($personal['audits'] === [$audit] && $personal['flash'][0] === 'ok', "A personal $kind switch keeps its original audit detail");
    $standing = $run([], ['toggle_result' => $change + ['standing_approval' => $proof]], $post);
    $audit[3] .= ' approval=standing_policy rev=8';
    fixes_check($standing['audits'] === [$audit] && $standing['flash'][0] === 'ok', "A policy-assisted $kind switch records the revision of its decision");
    $repeat = $run([], ['toggle_result' => ['ok' => true, 'changed' => false]], $post);
    fixes_check($repeat['audits'] === [] && $repeat['flash'][0] === 'ok', "A repeated $kind switch writes no audit");
    $refused = $run([], ['toggle_result' => ['ok' => false, 'error' => 'Approval required.']], $post);
    fixes_check($refused['audits'] === [] && $refused['flash'] === ['err', 'Approval required.'], "A refused $kind switch writes no audit");
}

echo "Automatic fixes page: $count checks passed\n";
