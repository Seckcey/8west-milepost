<?php
/**
 * automation_approvals.php (Automation Approvals, the inbox): runs the real page in a child process behind a
 * synthetic administrator, with the render, script, approval, assistant and guide libraries stubbed, and
 * checks what the page shows and, above all, what it lets someone decide.
 *
 * The page is a safety control, so the checks that matter most are about forms and tokens:
 *   - a decision form is rendered only on a card: every item in "Waiting for you", plus the one focused item;
 *   - each card carries one review token, used by its Approve and its Reject form, and the page never mints
 *     more tokens than the store keeps ($MP_REVIEW_CAP), so no token on the page is pushed out by a later card;
 *   - the POST fields are action, subject_type, subject_id, note and review_token;
 *   - the anchors and ?focus= still lead to the item, in whichever tab it is.
 * No database, no network. Every name here is made up.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/page_head_standin.php';
$count = 0;
function inbox_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }

$root = sys_get_temp_dir() . '/mp-approvals-inbox-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
copy(__DIR__ . '/../public/automation_approvals.php', $root . '/public/automation_approvals.php');
$written = ['public/automation_approvals.php', 'lib/render.php', 'lib/scripts.php', 'lib/automation.php', 'lib/automation_approval.php', 'lib/ai.php', 'lib/guide.php', 'run.php'];
$written[] = install_page_help_fixture($root);
register_shutdown_function(static function () use ($root, $written): void {
    foreach ($written as $file) @unlink($root . '/' . $file);
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root);
});
file_put_contents($root . '/lib/render.php', <<<'PHP'
<?php
const MP_ASSET_VER = 'synthetic';
function enforce_https(): void {}
function require_admin(): array { return ['id' => 7, 'role' => 'admin', 'tenant_id' => 1]; }
function csrf_token(): string { return 'synthetic-csrf'; }
function csrf_check(): void {}
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function time_ago(string $when): string { return $when === '' ? 'at an unknown time' : $when; }
function audit(...$args): void {}
function layout_header(...$args): void { $GLOBALS['title'] = (string)$args[0]; }
function mp_nav_icon(string $name): string { return '<svg class="nav-ico" data-icon="' . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . '"></svg>'; }
function layout_footer(...$args): void {}
PHP . "\n" . page_head_source());   // the real page head and row of tabs (lib/render.php), as the page prints them
file_put_contents($root . '/lib/scripts.php', <<<'PHP'
<?php
function scripts_list(): array { return array_map(static fn (int $id): array => ['id' => $id], array_keys($GLOBALS['fx']['script'])); }
function schedules_list(): array { return array_map(static fn (int $id): array => ['id' => $id], array_keys($GLOBALS['fx']['schedule'])); }
PHP);
file_put_contents($root . '/lib/automation.php', <<<'PHP'
<?php
function automations_list(): array { return array_map(static fn (int $id): array => ['id' => $id], array_keys($GLOBALS['fx']['automation'])); }
function automations_that_ran(): array { return array_fill_keys($GLOBALS['fx']['ran'] ?? [], true); }
function automation_is_history(array $automation, array $script, array $ran): bool { return !empty($automation['old_builtin']) && empty($automation['is_enabled']) && isset($ran[(int)$automation['id']]) && ($script['id'] ?? 0) === 1; }
function automation_broken_builtin_words(array $script, bool $ran = false): array { return ['Synthetic reason for script ' . ($script['id'] ?? 'none') . '.', $ran ? 'Synthetic way out after a run.' : 'Synthetic way out.']; }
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
function automation_approval_display_policy(): ?array { return $GLOBALS['fx']['policy'] ?? null; }
function automation_standing_ceiling(?array $policy): ?string { return empty($policy['enabled']) ? null : $policy['max_risk']; }
function automation_standing_wider_choices(?array $policy): array {
    return match (automation_standing_ceiling($policy)) { 'medium' => [], 'low' => ['medium'], default => ['low','medium'] };
}
function automation_standing_starting_items(object $pdo, ?array $policy, array $choices): array {
    if (!empty($GLOBALS['fx']['preview_unavailable'])) throw new PDOException('synthetic preview failure');
    return array_intersect_key($GLOBALS['fx']['starts'] ?? [], array_flip($choices));
}
function automation_standing_set_by_admin(object $pdo, string $choice, int $revision, bool $tick, ?string $ids): array {
    $GLOBALS['save'] = [$choice, $revision, $tick, $ids];
    return ['ok'=>true];
}
function db(): object { return new stdClass; }
function tenant_require(): int { return 1; }
function tenant_query(object $pdo,string $sql,array $params): object {
    if ($params !== [1,7] || !str_contains($sql,'SELECT username FROM users WHERE tenant_id=? AND id=?')) throw new LogicException('Unexpected setter lookup');
    return new class { public function fetchColumn(): string { return 'Synthetic administrator'; } };
}
function automation_standing_approval_source(string $state, string $kind, ?array $subject, array $script, array $policy, ?array $history): ?string {
    if ($state !== 'unreviewed' || $kind !== 'script' || $history === null || ($history && $history[0]['decision'] !== 'approved')) return null;
    $covered = ($script['fixture_risk'] ?? '') === 'low' || (($script['fixture_risk'] ?? '') === 'medium' && $policy['max_risk'] === 'medium');
    return $covered ? 'standing' : null;
}
function automation_approval_label(string $state, ?string $source=null): string {
    if ($state === 'approved' && $source === 'standing') return 'Approved by the built-in scripts policy';
    return ['approved' => 'Approved', 'rejected' => 'Rejected', 'unreviewed' => 'Not reviewed', 'stale' => 'Changed since approval',
            'missing_reference' => 'Reference missing', 'ai_review_required' => 'AI review required',
            'storage_unavailable' => 'Approval status unavailable', 'malformed' => 'Cannot be validated'][$state] ?? 'Unknown';
}
function automation_approval_effective_state(string $subject, string $script): string {
    if ($subject === 'approved' && $script === 'approved') return 'approved';
    return $subject !== 'approved' ? $subject : $script;
}
function automation_approval_v2_contract_valid(string $kind, array $subject, array $script): bool { return !empty($subject['v2_valid']); }
function automation_approval_review_context(string $kind, int $id): array {
    $GLOBALS['context_calls'][] = $kind . '-' . $id;
    $row = $GLOBALS['fx'][$kind][$id] ?? null;
    if ($row === null || !empty($row['unreadable'])) {
        return ['ok' => false, 'kind' => $kind, 'id' => $id, 'subject' => null, 'script' => null, 'fingerprint' => '',
                'subject_state' => 'missing_reference', 'script_state' => 'missing_reference', 'effective_state' => 'missing_reference', 'history' => null];
    }
    $script = $kind === 'script' ? $row : ($GLOBALS['fx']['script'][(int)$row['script_id']] ?? null);
    $scriptState = $script === null ? 'missing_reference' : (string)$script['state'];
    return ['ok' => true, 'kind' => $kind, 'id' => $id, 'subject' => $row, 'script' => $script, 'fingerprint' => (string)$row['fp'],
            'subject_state' => (string)$row['state'], 'script_state' => $scriptState,
            'effective_state' => automation_approval_effective_state((string)$row['state'], $scriptState), 'history' => $row['history'] ?? []]
        + array_intersect_key($row, ['standing_approval'=>true, 'policy_note'=>true, 'rejection_note'=>true]);
}
function automation_approval_record(...$args): array { throw new LogicException('This test never posts a decision'); }
function mp_approval_success_flash(...$args): string { return ''; }
function mp_approval_effective_label(...$args): string { return ''; }
PHP);
file_put_contents($root . '/lib/ai.php', <<<'PHP'
<?php
const MP_ASSISTANT_SUBJECT_ID = 1;
function ai_assistant_review_context(): array {
    $a = $GLOBALS['fx']['assistant'];
    return ['ok' => true, 'kind' => 'assistant', 'id' => 1, 'subject' => ['provider' => 'example', 'model' => 'example-model-1', 'system_prompt' => 'synthetic', 'script_types' => ['powershell', 'bash']] + ($a['subject'] ?? []),
            'script' => null, 'fingerprint' => (string)$a['fp'], 'subject_state' => (string)$a['state'], 'script_state' => '', 'effective_state' => (string)$a['state'], 'history' => $a['history'] ?? []]
        + ($a['context'] ?? []);
}
function ai_provider_catalog(): array { return ['example' => ['label' => 'Example AI']]; }
function ai_enabled(): bool { return false; }
// Only the assistant's POST reaches the recorder in this test; it records what it was asked and changes nothing.
function ai_assistant_record_decision(...$args): array { $GLOBALS['recorded'][] = $args; return ['ok' => true, 'state' => $args[0], 'effective_state' => $args[0]]; }
PHP);
file_put_contents($root . '/lib/guide.php', <<<'PHP'
<?php
function mp_guide_handle_dismiss(string $page): void {}
function mp_guide_current(): ?array { return null; }
function mp_guide_set(...$args): void {}
PHP);
file_put_contents($root . '/run.php', <<<'PHP'
<?php
// the fixture arrives on standard input: a long script makes it too long for a command line
$input = json_decode((string)stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
$GLOBALS['fx'] = $input['fx']; $GLOBALS['context_calls'] = []; $GLOBALS['title'] = '';
foreach (['script', 'schedule', 'automation'] as $k) {   // JSON turns integer keys into strings and back
    $GLOBALS['fx'][$k] = array_combine(array_map('intval', array_keys($GLOBALS['fx'][$k])), array_values($GLOBALS['fx'][$k])) ?: [];
}
$_GET = $input['get']; $_POST = $input['post'] ?? []; $_SERVER['REQUEST_METHOD'] = $_POST ? 'POST' : 'GET'; $_SESSION = $input['session'] ?? [];
register_shutdown_function(static function (): void {
    echo "\n__TEST_STATE__" . json_encode(['title' => $GLOBALS['title'], 'tokens' => $_SESSION['mp_review_tokens'] ?? [], 'context_calls' => $GLOBALS['context_calls'],
        'save' => $GLOBALS['save'] ?? null, 'flash' => $_SESSION['mp_flash'] ?? null, 'recorded' => $GLOBALS['recorded'] ?? []]);
});
require __DIR__ . '/public/automation_approvals.php';
PHP);

$fp = static fn (string $seed): string => hash('sha256', $seed);
$long = implode("\n", array_map(static fn (int $n): string => "Write-Output 'line $n'", range(1, 55)));
$fx = [
    'assistant' => ['state' => 'approved', 'fp' => $fp('assistant'), 'history' => [['decided_at' => '3 days ago', 'decision' => 'approved', 'fingerprint' => $fp('assistant'), 'note' => 'Checked the set-up.']]],
    'script' => [
        1 => ['id' => 1, 'name' => 'Clear <b>temp</b> files', 'language' => 'powershell', 'platform' => 'windows', 'risk_level' => 'Medium', 'version' => 2,
              'body' => "Remove-Item \$env:TEMP\\* -Recurse\nWrite-Output 'done'", 'state' => 'unreviewed', 'fp' => $fp('s1'), 'history' => []],
        2 => ['id' => 2, 'name' => 'Collect update log', 'language' => 'powershell', 'risk_level' => 'low', 'version' => 4, 'body' => $long, 'state' => 'stale', 'fp' => $fp('s2'),
              'history' => [['decided_at' => '9 days ago', 'decision' => 'approved', 'fingerprint' => $fp('s2-older'), 'note' => 'Earlier version.']]],
        3 => ['id' => 3, 'name' => 'Disk usage report', 'language' => 'bash', 'risk_level' => 'low', 'version' => 1, 'body' => 'df -h', 'state' => 'approved', 'fp' => $fp('s3'),
              'history' => [['decided_at' => '2 days ago', 'decision' => 'approved', 'fingerprint' => $fp('s3'), 'note' => '']]],
        4 => ['id' => 4, 'name' => 'Reset the print queue', 'language' => 'cmd', 'risk_level' => 'high', 'version' => 3, 'body' => 'net stop spooler', 'state' => 'rejected', 'fp' => $fp('s4'),
              'history' => [['decided_at' => '1 day ago', 'decision' => 'rejected', 'fingerprint' => $fp('s4'), 'note' => 'Stops printing for everyone.']]],
    ],
    'schedule' => [
        1 => ['id' => 1, 'name' => 'Weekly disk report', 'script_id' => 3, 'scope_type' => 'client', 'scope_id' => 10, 'recurrence' => 'weekly', 'dow' => 1, 'at_time' => '06:00:00',
              'is_enabled' => 1, 'state' => 'unreviewed', 'fp' => $fp('sc1'), 'history' => []],
        2 => ['id' => 2, 'name' => 'Nightly disk report', 'script_id' => 3, 'scope_type' => 'global', 'scope_id' => null, 'recurrence' => 'daily', 'at_time' => '02:00:00',
              'is_enabled' => 0, 'state' => 'approved', 'fp' => $fp('sc2'), 'history' => [['decided_at' => '2 days ago', 'decision' => 'approved', 'fingerprint' => $fp('sc2'), 'note' => '']]],
    ],
    'automation' => [
        1 => ['id' => 1, 'name' => 'Clear temp files when the disk is nearly full', 'script_id' => 1, 'match_rule' => 'disk_pct:C:', 'match_severity' => 'warning', 'scope_type' => 'global',
              'scope_id' => null, 'cooldown_min' => 240, 'max_per_day' => 2, 'is_enabled' => 1, 'state' => 'approved', 'fp' => $fp('au1'),
              'history' => [['decided_at' => '5 days ago', 'decision' => 'approved', 'fingerprint' => $fp('au1'), 'note' => '']]],
    ],
];
/** @param array<string,mixed> $get */
$run = static function (array $get = [], ?array $fixture = null, array $post = [], array $session = []) use ($root, $fx): array {
    $arg = json_encode(['get' => $get, 'fx' => $fixture ?? $fx, 'post' => $post, 'session' => $session], JSON_THROW_ON_ERROR);
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    fwrite($pipes[0], $arg); fclose($pipes[0]); $html = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    if ($err !== '' || !str_contains($html, '__TEST_STATE__')) throw new RuntimeException('Page failed: ' . $err . substr($html, -600));
    [$html, $state] = explode('__TEST_STATE__', $html, 2);
    return ['html' => $html] + json_decode($state, true, 32, JSON_THROW_ON_ERROR);
};
/** Every decision form on the page, as [action, subject_type, subject_id, token, has a note field]. */
$forms = static function (string $html): array {
    preg_match_all('/<form method="post"[^>]*>(.*?)<\/form>/s', $html, $m);
    return array_map(static function (string $f): array {
        $field = static fn (string $name): string => preg_match('/name="' . $name . '" value="([^"]*)"/', $f, $x) === 1 ? $x[1] : '';
        return ['action' => $field('action'), 'type' => $field('subject_type'), 'id' => $field('subject_id'), 'token' => $field('review_token'),
                'csrf' => $field('csrf'), 'note' => preg_match('/<input name="note"/', $f) === 1, 'required' => str_contains($f, '<input name="note" maxlength="500" required>')];
    }, array_values(array_filter($m[1], static fn(string $f): bool => !str_contains($f, 'value="save_builtin_policy"'))));
};
/** One card or row, by its anchor. */
$item = static function (string $html, string $anchor): string {
    if (preg_match('/<(article|div) class="ap-(card|row)[^"]*" id="' . preg_quote($anchor, '/') . '">.*?<\/\1>\s*(?=<(article|div) class="ap-(card|row)|<\/div>\s*(<p class="muted small ap-tabnote">|$))/s', $html, $m) !== 1) {
        throw new RuntimeException("No item $anchor on the page");
    }
    return $m[0];
};
$tabOn = static fn (string $html): string => preg_match('/<a class="seg-btn is-on" href="\?tab=([a-z]+)" aria-current="page">/', $html, $m) === 1 ? $m[1] : '';

/* ── Waiting for you: the default view. ── */
$r = $run();
$h = $r['html'];
inbox_check(substr_count($h, 'value="save_builtin_policy"') === 1 && str_contains($h, 'name="coverage" value="off" checked')
    && str_contains($h, 'name="policy_revision" value="0"'), 'one separate policy form starts Off at revision zero');
inbox_check($r['title'] === 'Automation Approvals' && str_contains($h, '<h1>Automation Approvals</h1>'), 'The page keeps its name');
inbox_check(str_contains($h, '<div class="page-head"><div class="page-head-copy"><nav class="mp-crumbs" aria-label="Breadcrumb"><ol><li><a href="automation.php">Scripts and fixes</a></li></ol></nav><h1>Automation Approvals</h1><p class="page-sub">Nothing runs by itself until someone approves the exact version shown here.')
    && substr_count($h, 'Back to Scripts and fixes') <= 1,
    'The shared page head: the crumb and the Scripts and fixes row of tabs are the way back, and there is no Back button (an empty list still offers its one button)');
inbox_check(preg_match('~<div class="ap-filter">\s*<span class="ap-filter-label" aria-hidden="true">Show</span>\s*<nav class="seg ap-tabs" aria-label="Approvals by decision">~', $h) === 1
    && strpos($h, 'aria-label="Scripts and fixes"') < strpos($h, 'class="ap-filter"'), 'Waiting, Approved and Rejected read as a filter of the list, with their own label, under the page\'s row of tabs');
inbox_check(str_contains($h, '<p class="page-sub">Nothing runs by itself until someone approves the exact version shown here. Approving does not turn anything on.</p>'),
    'Two plain sentences say what the page is for');
inbox_check($tabOn($h) === 'waiting', '"Waiting for you" is the default tab');
inbox_check(preg_match('/Waiting for you <small>4<\/small>.*Approved <small>3<\/small>.*Rejected <small>1<\/small>/s', $h) === 1, 'The tabs count what is in them: 4 waiting, 3 approved, 1 rejected');
foreach (['script-1', 'script-2', 'schedule-1', 'automation-1'] as $a) inbox_check(substr_count($h, 'id="' . $a . '"') === 1 && str_contains($h, '<article class="ap-card" id="' . $a . '">'), "$a is waiting and is a card");
foreach (['assistant', 'script-3', 'script-4', 'schedule-2'] as $a) inbox_check(!str_contains($h, 'id="' . $a . '"'), "$a is not waiting, so it is not on this tab");

$f = $forms($h);
inbox_check(count($f) === 8, 'Four cards, two forms each (Approve and Reject): ' . count($f));
$byItem = [];
foreach ($f as $form) {
    inbox_check($form['csrf'] === 'synthetic-csrf' && $form['note'] && in_array($form['action'], ['approve', 'reject'], true), 'Every form posts csrf, action and a note');
    inbox_check(preg_match('/^[0-9a-f]{64}$/', $form['token']) === 1, 'Every form carries an opaque review token');
    inbox_check($form['action'] !== 'reject' || $form['required'], 'Reject keeps its required reason');
    $byItem[$form['type'] . '-' . $form['id']][$form['action']] = $form['token'];
}
inbox_check(array_keys($byItem) === ['script-1', 'script-2', 'schedule-1', 'automation-1'], 'The forms name exactly the four waiting items, by subject_type and subject_id');

/* A fix that no longer fits its built-in cannot be approved, so its card says the way out and offers no decision. */
$noFit = $fx;
$noFit['automation'][1] = ['state' => 'malformed', 'fp' => '', 'v2_policy' => ['match_rule_key' => 'disk_pct:C:'], 'v2_valid' => 0] + $noFit['automation'][1];
$noFit['script'][1]['state'] = 'unreviewed';
$noFit['script'][2] = ['state' => 'malformed', 'fp' => ''] + $noFit['script'][2];
$noFitPage = $run([], $noFit)['html'];
$card = $item($noFitPage, 'automation-1');
inbox_check(str_contains($card, '<span class="tag tag-st-open">Cannot run</span>') && str_contains($card, '<p class="ap-warn">Synthetic reason for script 1. Synthetic way out.</p>')
    && str_contains($card, '<a href="automation.php#automation-1">Open it on Scripts and fixes</a>'), 'A fix that no longer fits its built-in says why, what to do and where');
inbox_check(!preg_match('/save it again|Correct it|After you approve|until this version is approved|before you approve it|Decide the script first|Open its script/', $card) && !in_array('automation', array_column($forms($noFitPage), 'type'), true),
    'and never says to save it again, to correct it, or to approve it or its script');
inbox_check(str_contains($card, 'It is switched on.') && str_contains($card, '<summary>View history</summary>'), 'and keeps its facts and its history');
$old = $noFit;
$old['automation'][1]['old_builtin'] = 1;
$old['automation'][2] = ['id' => 2, 'name' => 'Old fix', 'is_enabled' => 0] + $old['automation'][1];
$old['ran'] = [1, 2];
$oldPage = $run([], $old)['html'];
inbox_check(!str_contains($oldPage, 'automation-2') && !str_contains($oldPage, 'Old fix') && preg_match('/Waiting for you <small>4<\/small>.*Approved <small>3<\/small>.*Rejected <small>1<\/small>/s', $oldPage) === 1,
    'An old built-in fix that is off and has run waits for no decision: it is not on the page and not in a count');
inbox_check(str_contains($item($oldPage, 'automation-1'), '<p class="ap-warn">Synthetic reason for script 1. Synthetic way out after a run.</p>'), 'One that is still on stays, and says what to do now that it has run');
$old['ran'] = [];
inbox_check(str_contains($item($run([], $old)['html'], 'automation-2'), 'Synthetic way out.'), 'One that never ran stays, because it can be deleted');
inbox_check(str_contains($item($noFitPage, 'script-2'), 'Open it on Scripts and fixes, save it again, then reload this page.') && str_contains($item($noFitPage, 'script-2'), 'This item cannot be decided right now'),
    'A script whose saved settings are unreadable still says to save it again');
foreach ($byItem as $a => $pair) inbox_check(count($pair) === 2 && $pair['approve'] === $pair['reject'], "$a: its Approve and its Reject use the card's one token");
inbox_check(count(array_unique(array_column($f, 'token'))) === 4 && count($r['tokens']) === 4, 'One token per card: 4 minted, 4 stored (the store keeps 200)');
foreach ($r['tokens'] as $tok => $meta) {
    inbox_check($meta['uid'] === 7 && preg_match('/^[0-9a-f]{64}$/', $meta['fp']) === 1 && in_array($tok, array_column($f, 'token'), true), 'Each stored token belongs to this administrator, holds the version it was minted for, and is on the page');
}
inbox_check(($r['tokens'][$byItem['script-2']['approve']]['fp'] ?? '') === $fp('s2') && $r['tokens'][$byItem['script-2']['approve']]['t'] === 'script' && $r['tokens'][$byItem['script-2']['approve']]['id'] === 2,
    'A token is bound server-side to the item and the exact version shown');
inbox_check(count($r['context_calls']) === count(array_unique($r['context_calls'])) && count($r['context_calls']) === 7, 'Each item is read once: one review context per script, task and fix');
inbox_check(!str_contains($h, '<script') && !str_contains($h, 'onsubmit') && !str_contains($h, 'confirm('), 'The page runs no script and opens no browser dialog');
inbox_check(substr_count($h, '<button class="btn-sm btn-primary">Approve this version</button>') === 4, 'The button says what is approved: this version');
inbox_check(substr_count($h, '<details class="ap-reject">') === 4 && !str_contains($h, '<details class="ap-reject" open'), 'Reject is a fold that starts closed on every card');
inbox_check(substr_count($h, '<button class="btn-sm btn-danger">Confirm reject</button>') === 4, 'Confirming a rejection is its second step');

/* ── What a card says. ── */
$c = $item($h, 'script-1');
inbox_check(str_contains($c, '<span class="ap-kind">Script</span><h3>Clear &lt;b&gt;temp&lt;/b&gt; files</h3><span class="tag tag-st-acked">Waiting</span>') && !str_contains($h, '<b>temp</b>'), 'A card names what it is, escaped, with its status');
inbox_check(str_contains($c, 'PowerShell for Windows, medium risk. Version 2. Used by 1 alert-triggered fix.'), 'A script says its kind, its risk and what uses it');
inbox_check(str_contains($c, 'No one has approved this version yet.'), 'It says what has happened to this version');
inbox_check(str_contains($c, 'Something that uses this script is switched on. Turn it off on Scripts and fixes first: an approval is refused while it is on.'), 'It warns before an approval that would be refused');
inbox_check(str_contains($c, '<div class="ap-script-cap">Script, 2 lines</div>') && str_contains($c, "Write-Output &#039;done&#039;</pre>") && !str_contains($c, '<details class="ap-more'), 'A short script is shown whole, escaped');
inbox_check(str_contains($c, '<b>After you approve:</b> nothing turns on. The scheduled tasks and alert-triggered fixes that use this script can then be approved and turned on.'), 'It says what happens after an approval');
$c = $item($h, 'script-2');
inbox_check(str_contains($c, 'It changed after it was approved 9 days ago, so that approval no longer counts.') && str_contains($c, '<span class="tag tag-st-acked">Changed since approval</span>'), 'A changed script says what changed since the last approval');
// An approver always sees the whole script: no excerpt and nothing to open. A long one scrolls inside its box.
inbox_check(str_contains($c, '<div class="ap-script-cap">Script, 55 lines (scroll to read all of it)</div>'), 'A long script says how long it is');
inbox_check(preg_match_all('/<pre class="mp-code ap-code" tabindex="0">(.*?)<\/pre>/s', $c, $m) === 1 && substr_count($m[1][0], "\n") === 54 && str_contains($m[1][0], 'line 1&#039;') && str_contains($m[1][0], 'line 55'),
    'All 55 lines are in the card, once');
inbox_check(!str_contains($h, 'ap-more') && !str_contains($h, 'ap-excerpt') && !str_contains($h, 'Show all'), 'There is no excerpt and no "Show all" on the page');
$css = (string)file_get_contents(__DIR__ . '/../public/assets/css/approvals.css');
inbox_check(preg_match('/\.ap-code\{[^}]*white-space:pre-wrap;overflow-wrap:anywhere;/', $css) === 1 && preg_match('/\.ap-code\{[^}]*white-space:pre[;}]/', $css) === 0,
    'A long line wraps: the end of a line can never sit unseen off to the right');
inbox_check(preg_match('/\.ap-code\{[^}]*max-height:calc\(24 \* 1\.45em \+ 26px\);overflow-x:hidden;overflow-y:auto;/', $css) === 1, 'A long script scrolls up and down in a box about 24 lines tall, never sideways');
inbox_check(str_contains($c, '<td class="muted small">an earlier version</td>') && str_contains($c, '<summary>View history</summary>'), 'History stays, behind "View history", and says which version a decision was for');
$c = $item($h, 'schedule-1');
inbox_check(str_contains($c, 'Runs “Disk usage report” every Monday at 06:00 UTC. Applies to: Client #10. It is switched on.'), 'A scheduled task says what it runs, when and where');
inbox_check(str_contains($c, 'Its script is approved.') && str_contains($c, 'It is switched on, but it will not run until this version is approved.'), 'It says its script is approved, and that being on is not enough');
inbox_check(str_contains($c, 'Turn it off on Scripts and fixes before you approve it: an approval is refused while it is switched on.'), 'It warns before an approval that would be refused');
$c = $item($h, 'automation-1');
inbox_check(str_contains($c, 'Runs “Clear &lt;b&gt;temp&lt;/b&gt; files” when an alert whose name contains “disk_pct:C:” opens at warning level. Applies to: All computers. It is switched on.'), 'An alert-triggered fix says what it runs, when and where');
inbox_check(str_contains($c, 'It waits at least 240 minutes before running again on the same computer, and runs at most 2 times a day in total.') && str_contains($c, 'It does not check afterwards whether the alert cleared.'), 'It states its limits and whether it checks the result');
inbox_check(str_contains($c, 'This version was approved 5 days ago.') && str_contains($c, 'Its script is not approved yet (waiting). Decide the script first.') && str_contains($c, '<a href="?focus=script-1#script-1">Open its script</a>'),
    'An approved fix held up by its script says so and links to the script');
inbox_check(str_contains($c, 'It is switched on, but it will not run until its script is approved.'), 'The block is attributed to the script');
inbox_check(!str_contains($c, 'Turn it off on Scripts and fixes before you approve it'), 'An already approved fix is not told to be turned off before approving');

/* ── No word that only its authors understand. ── */
foreach (['singleton', 'binds', 'fingerprint', 'dispatcher', 'legacy trigger', 'production-approved', 'Needs your OK', 'current revision', 'V2 blocked'] as $word) {
    inbox_check(stripos($h, $word) === false, "The page does not say \"$word\"");
}

/* ── Approved and Rejected: one line each, no decision form. ── */
$r = $run(['tab' => 'approved']);
$h = $r['html'];
inbox_check($tabOn($h) === 'approved' && $forms($h) === [] && $r['tokens'] === [], 'The Approved tab renders no form and mints no token');
foreach (['assistant', 'script-3', 'schedule-2'] as $a) inbox_check(str_contains($h, '<div class="ap-row" id="' . $a . '">'), "$a is one line on the Approved tab");
$c = $item($h, 'script-3');
inbox_check(str_contains($c, '<b>Disk usage report</b><span class="tag tag-st-resolved">Approved</span>') && str_contains($c, 'This version was approved 2 days ago.'), 'A line says what it is and when it was approved');
inbox_check(str_contains($c, '<a class="btn-sm btn-ghost" href="?tab=approved&amp;focus=script-3#script-3">Open</a>') && str_contains($c, '<summary>View history</summary>'), 'A line opens the item and shows its history');
inbox_check(!str_contains($h, 'df -h'), 'A script body is not printed on a one-line row');
$r = $run(['tab' => 'rejected']);
$h = $r['html'];
inbox_check($tabOn($h) === 'rejected' && $forms($h) === [] && str_contains($h, '<div class="ap-row" id="script-4">'), 'The Rejected tab lists the rejected script, with no form');
inbox_check(str_contains($item($h, 'script-4'), 'This version was rejected 1 day ago. Reason: Stops printing for everyone.'), 'A rejected line gives the reason');

/* ── Anchors and ?focus=: the item is shown as a card, with a ring, in the tab it belongs to. ── */
$r = $run(['focus' => 'script-4']);
$h = $r['html'];
inbox_check($tabOn($h) === 'rejected' && str_contains($h, '<article class="ap-card mp-focus" id="script-4">'), '?focus= on a rejected script opens the Rejected tab with that script as a ringed card');
inbox_check(count($forms($h)) === 2 && count($r['tokens']) === 1, 'The focused item, and only it, gets its forms and one token');
inbox_check(str_contains($h, '<button class="btn-sm btn-primary mp-btn-highlight">Approve this version</button>'), 'Its Approve button is highlighted');
$r = $run(['focus' => 'assistant']);
$h = $r['html'];
inbox_check($tabOn($h) === 'approved' && str_contains($h, '<article class="ap-card mp-focus" id="assistant">') && str_contains($h, '<span class="ap-kind">Script assistant (AI)</span>'), 'The assistant is an ordinary card under its own anchor');
$c = $item($h, 'assistant');
inbox_check(str_contains($c, 'It uses Example AI, model example-model-1. It is switched off.') && str_contains($c, 'To withdraw this approval, reject this version below. Approving it again changes nothing.'), 'It says what it uses, and how to withdraw an approval');
inbox_check(preg_match('/<details class="mp-adv ap-tech"><summary>Technical details<\/summary>.*?<code>ai\.enabled<\/code>.*?<\/details>/s', $c) === 1 && !str_contains(preg_replace('/<details class="mp-adv ap-tech">.*?<\/details>/s', '', $c), 'ai.enabled'),
    'The setting name and the hash are inside "Technical details" only');
$authFact = 'This approval covers that too: a switch between an API key and a subscription needs a new approval.';
$rolesFact = 'This approval covers the role models listed here too. While a role has its own model, any change to the AI connection needs a new approval.';
inbox_check(!str_contains($c, $authFact) && !str_contains($c, 'has not been reviewed') && !str_contains($c, 'uses its own model') && !str_contains($c, $rolesFact)
    && !str_contains($c, 'could not be read'), 'A connection that names no auth mode and overrides no role says nothing about either, and asks for no model review');
/* The review context says why a version is approved without a decision, or why it cannot be. The card shows that text
   once: as a warning while something holds the approval, as a plain fact otherwise. Nothing when there is nothing to say. */
$why = 'Synthetic reason <b>one</b> & "two".';
$whyHtml = 'Synthetic reason &lt;b&gt;one&lt;/b&gt; &amp; &quot;two&quot;.';
$unreviewed = $fx;
$unreviewed['assistant'] = ['state' => 'stale', 'subject' => ['tenant_ai_auth' => 'subscription'],
    'context' => ['model_review_required' => true, 'review_holds' => ['model'], 'explanation' => $why]] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $unreviewed)['html'], 'assistant');
inbox_check(str_contains($c, '<p class="ap-fact">The model is reached with a subscription. ' . $authFact . '</p>') && str_contains($c, '<p class="ap-warn">' . $whyHtml . '</p>')
    && !str_contains($c, '<p class="ap-fact">' . $whyHtml) && substr_count($c, 'Synthetic reason') === 1 && !str_contains($c, '<b>one</b>'),
    'The card says the approval covers the auth mode, and shows once, escaped and as a warning, why this version needs an administrator’s approval');
$unreviewed['assistant'] = ['subject' => ['tenant_ai_auth' => 'api_key'], 'context' => ['explanation' => $why]] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $unreviewed)['html'], 'assistant');
inbox_check(str_contains($c, 'The model is reached with an API key. ' . $authFact) && str_contains($c, '<p class="ap-fact">' . $whyHtml . '</p>') && !str_contains($c, 'ap-warn'),
    'With nothing holding the approval the same text is a plain fact, and a reviewed model on an API key asks for no model review');
$unreviewed['assistant'] = ['context' => ['explanation' => '  ']] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $unreviewed)['html'], 'assistant');
inbox_check(!str_contains($c, '<p class="ap-fact"></p>') && !str_contains($c, '<p class="ap-fact">  </p>') && !str_contains($c, 'ap-warn'), 'An empty explanation adds no line');
/* AI staff roles that have their own model: the card names each one, and marks a model that has not been reviewed. */
$roleRows = [
    ['role' => 'reviewer', 'role_label' => 'Reviewer', 'provider' => 'xai', 'provider_label' => 'Grok (xAI)', 'model' => 'grok-synthetic-fast',
        'model_label' => 'Grok <Synthetic> Fast', 'auth' => 'api_key', 'reviewed' => false],
    ['role' => 'supervisor', 'role_label' => 'Supervisor', 'provider' => 'anthropic', 'provider_label' => 'Anthropic', 'model' => 'claude-synthetic-1',
        'model_label' => 'Claude Synthetic', 'auth' => 'subscription', 'reviewed' => true],
    ['role' => 'scribe', 'role_label' => 'Scribe', 'provider' => 'openai', 'provider_label' => 'OpenAI', 'model' => 'gpt-synthetic', 'model_label' => 'gpt-synthetic',
        'auth' => 'api_key', 'reviewed' => true],
];
$unreviewed['assistant'] = ['state' => 'unreviewed', 'context' => ['roles' => $roleRows, 'model_review_required' => true, 'review_holds' => ['role_model'], 'explanation' => $why]] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $unreviewed)['html'], 'assistant');
inbox_check(str_contains($c, '<p class="ap-fact">The Reviewer role uses its own model: Grok (xAI), model Grok &lt;Synthetic&gt; Fast (grok-synthetic-fast), reached with an API key. This model has not been reviewed for this assistant.</p>')
    && str_contains($c, '<p class="ap-fact">The Supervisor role uses its own model: Anthropic, model Claude Synthetic (claude-synthetic-1), reached with a subscription.</p>')
    && str_contains($c, '<p class="ap-fact">The Scribe role uses its own model: OpenAI, model gpt-synthetic, reached with an API key.</p>'),
    'The card lists each role that has its own model with its lab, model and auth mode, escaped, and marks the one that has not been reviewed');
inbox_check(substr_count($c, 'This model has not been reviewed for this assistant.') === 1 && str_contains($c, '<p class="ap-fact">' . $rolesFact . '</p>')
    && str_contains($c, '<p class="ap-warn">' . $whyHtml . '</p>') && !str_contains($c, 'could not be read'),
    'Only that role is marked; the card says the approval covers the role models, and why this version needs an approval');
$withSnapshots = $fx;
$roleRows[0]['effort'] = 'high';
$withSnapshots['assistant'] = ['subject' => ['tenant_ai_effort' => 'low'], 'context' => [
    'routing_snapshot_available' => true, 'roles' => $roleRows, 'source' => 'approval_carry',
    'explanation' => 'Carried from the administrator approval recorded on 2026-01-02.']] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $withSnapshots)['html'], 'assistant');
inbox_check(str_contains($c, 'at low effort') && str_contains($c, 'at high effort')
    && str_contains($c, 'Adding or removing a role override needs a new approval.')
    && str_contains($c, 'Carried from the administrator approval recorded on 2026-01-02.')
    && !str_contains($c, 'If any of them changes') && !str_contains($c, $rolesFact),
    'The snapshot card shows the reviewed efforts and the human approval without a conflicting change warning');
$withSnapshots['assistant'] = ['state' => 'unreviewed', 'history' => [], 'context' => ['routing_snapshot_available' => true]] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $withSnapshots)['html'], 'assistant');
inbox_check(str_contains($c, 'This approval covers the provider, model and effort shown')
    && str_contains($c, 'After you approve,') && str_contains($c, 'A subscription must also stay with the same provider.')
    && str_contains($c, 'Keys and addresses are not part of it and are never shown here.')
    && str_contains($c, 'Adding or removing a role override needs a new approval.'),
    'Before the first approval the card describes its scope, future carry and the privacy of keys and addresses');
$unreviewed['assistant'] = ['state' => 'unreviewed', 'context' => ['roles_unavailable' => true]] + $fx['assistant'];
$c = $item($run(['focus' => 'assistant'], $unreviewed)['html'], 'assistant');
inbox_check(str_contains($c, '<p class="ap-warn">One or more roles use their own model, but those models could not be read just now, so they are not listed here. Reload this page before you approve it.</p>')
    && !str_contains($c, 'uses its own model:') && !str_contains($c, $rolesFact), 'When the role models cannot be read the card says so instead of listing none');
$r = $run(['focus' => 'assistant'], $unreviewed);
$mine = array_values(array_filter($forms($r['html']), static fn (array $x): bool => $x['type'] === 'assistant'));
$c = $item($r['html'], 'assistant');
inbox_check(array_column($mine, 'action') === ['reject'] && !str_contains($c, 'Approve this version') && !str_contains($c, 'value="approve"')
    && str_contains($c, '<p class="ap-note">This set-up cannot be approved until the models used by AI staff roles can be read. Reload this page to approve it.</p>')
    && ($r['tokens'][$mine[0]['token']]['reject_only'] ?? null) === true,
    'While the role models cannot be read the card offers only a rejection, and its token is marked reject-only');
$plainToken = array_values(array_filter($forms($run(['focus' => 'assistant'], ['assistant' => ['state' => 'unreviewed'] + $fx['assistant']] + $fx)['html']), static fn (array $x): bool => $x['type'] === 'assistant'));
inbox_check(array_column($plainToken, 'action') === ['approve', 'reject'], 'With the role models read the assistant card still offers Approve and Reject');
/* The POST refuses an approval made with a reject-only token, and still records a rejection with one. */
$tokenMeta = static fn (array $extra): array => ['tok-1' => ['t' => 'assistant', 'id' => 1, 'fp' => $fp('assistant'), 'uid' => 7, 'exp' => time() + 600] + $extra];
$decidePost = static fn (string $action): array => ['action' => $action, 'subject_type' => 'assistant', 'subject_id' => '1', 'note' => 'Synthetic reason', 'review_token' => 'tok-1'];
$r = $run([], null, $decidePost('approve'), ['mp_review_tokens' => $tokenMeta(['reject_only' => true])]);
inbox_check($r['recorded'] === [] && ($r['flash'][0] ?? '') === 'err' && str_contains((string)($r['flash'][1] ?? ''), 'cannot be approved from that page') && $r['tokens'] === [],
    'An approval with a reject-only token records nothing, says why, and uses up the token');
$r = $run([], null, $decidePost('reject'), ['mp_review_tokens' => $tokenMeta(['reject_only' => true])]);
inbox_check(count($r['recorded']) === 1 && $r['recorded'][0][0] === 'rejected' && $r['recorded'][0][3] === $fp('assistant') && ($r['flash'][0] ?? '') === 'ok',
    'A rejection with a reject-only token is recorded for the reviewed fingerprint');
$r = $run([], null, $decidePost('approve'), ['mp_review_tokens' => $tokenMeta([])]);
inbox_check(count($r['recorded']) === 1 && $r['recorded'][0][0] === 'approved' && ($r['flash'][0] ?? '') === 'ok', 'An approval with an ordinary token reaches the recorder');
$r = $run(['focus' => 'schedule-1']);
inbox_check($tabOn($r['html']) === 'waiting' && str_contains($r['html'], '<article class="ap-card mp-focus" id="schedule-1">') && count($r['tokens']) === 4, '?focus= on a waiting item rings its card and mints nothing extra');
$r = $run(['focus' => 'script-4', 'tab' => 'approved']);
inbox_check($tabOn($r['html']) === 'rejected' && str_contains($r['html'], '<article class="ap-card mp-focus" id="script-4">') && count($r['tokens']) === 1,
    '?focus= wins over ?tab=: a link to an item lands on it, in its own tab');
$r = $run(['focus' => 'automation-1']);
inbox_check(strpos($r['html'], 'id="automation-1"') < strpos($r['html'], 'id="script-1"'), 'The focused item is the first card');
$r = $run(['focus' => 'script-99999999999999999999x', 'tab' => 'nonsense']);
inbox_check($tabOn($r['html']) === 'waiting' && !str_contains($r['html'], 'mp-focus'), 'An unknown focus or tab is ignored');

/* ── Nothing waiting. ── */
$done = $fx;
foreach (['script', 'schedule', 'automation'] as $k) foreach ($done[$k] as $id => $row) { $done[$k][$id]['state'] = 'approved'; }
$r = $run([], $done);
$h = $r['html'];
inbox_check(str_contains($h, '<span class="mp-empty-ico" aria-hidden="true"><svg class="nav-ico" data-icon="fixes"></svg></span><b>Nothing is waiting for approval</b>') && !str_contains($h, '✓</span>'), 'The empty inbox has the shared line icon, not a typed tick');
inbox_check(str_contains($h, '<b>Nothing is waiting for approval</b>') && str_contains($h, '<a class="btn-ghost" href="automation.php">Back to Scripts and fixes</a>') && $forms($h) === [] && $r['tokens'] === [],
    'With nothing waiting the page says so, offers the way back, and renders no form');
inbox_check(preg_match('/Waiting for you <small>0<\/small>.*Approved <small>8<\/small>/s', $h) === 1, 'The counts follow');

/* ── An item whose current version cannot be read. ── */
$broken = $fx; $broken['script'][5] = ['unreadable' => true];
$r = $run([], $broken);
$c = $item($r['html'], 'script-5');
inbox_check(str_contains($c, 'Current revision unavailable') && !str_contains($c, '<form') && count($r['tokens']) === 4, 'An unreadable item is shown as unavailable, with no form and no token');

/* ── More waiting than the token store keeps. ── */
$many = $fx;
for ($i = 100; $i < 305; $i++) $many['script'][$i] = ['id' => $i, 'name' => 'Bulk script ' . $i, 'language' => 'bash', 'version' => 1, 'body' => 'true', 'state' => 'unreviewed', 'fp' => $fp('bulk' . $i), 'history' => []];
$r = $run([], $many);
$h = $r['html'];
$f = $forms($h);
inbox_check(substr_count($h, '<article class="ap-card"') === 200 && count($f) === 400, 'With 209 waiting, the page renders 200 cards: as many as the token store keeps');
inbox_check(count($r['tokens']) === 200 && array_diff(array_unique(array_column($f, 'token')), array_keys($r['tokens'])) === [], 'Every token on the page is still in the store: none was pushed out by a later card');
inbox_check(str_contains($h, '9 more are waiting. Decide these first, then reload this page.') && preg_match('/Waiting for you <small>209<\/small>/', $h) === 1, 'The page says how many more are waiting');
inbox_check(!str_contains($h, 'id="script-304"'), 'The last of the 209 is beyond what this page carries');
$r = $run(['focus' => 'script-304'], $many);
$h = $r['html'];
$f = $forms($h);
inbox_check(strpos($h, '<article class="ap-card mp-focus" id="script-304">') !== false && strpos($h, 'id="script-304"') < strpos($h, 'id="script-1"'), 'Focused, that same item is rendered first');
$mine = array_values(array_filter($f, static fn (array $x): bool => $x['type'] === 'script' && $x['id'] === '304'));
inbox_check(count($mine) === 2 && isset($r['tokens'][$mine[0]['token']]) && $r['tokens'][$mine[0]['token']]['id'] === 304, 'and it has its two forms and a token that is in the store');
inbox_check(substr_count($h, '<article class="ap-card') === 200 && count($r['tokens']) === 200, 'The page still renders no more cards than the store keeps');

$active = $fx;
$active['policy'] = ['tenant_id'=>1,'enabled'=>1,'max_risk'=>'medium','revision'=>8,'set_by_user_id'=>7,'set_at'=>'2026-11-19 12:30:00'];
$active['script'][1]['fixture_risk'] = 'medium';
$active['script'][1]['state'] = 'approved';
$active['script'][1]['standing_approval'] = ['item'=>'standing','script'=>'standing','revision'=>8];
$active['script'][3]['fixture_risk'] = 'low';
$h = $run(['tab'=>'approved'], $active)['html'];
inbox_check(str_contains($h, 'name="coverage" value="medium" checked') && str_contains($h, 'name="policy_revision" value="8"')
    && str_contains($h, 'Last set by Synthetic administrator on 2026-11-19 12:30:00 UTC.'), 'Card shows current risk, revision and the human who set it');
foreach (['0 scripts','1 script','2 scripts'] as $number) {
    inbox_check(str_contains($h,$number.' covered in your library'), 'Actual library preview shows '.$number);
}
$policyRow = $item($h,'script-1');
$personalRow = $item($h,'script-3');
inbox_check(str_contains($h, 'whether it applies to every device or to one client'), 'policy card explains coverage for both scopes');
inbox_check(str_contains($policyRow,'Approved by the built-in scripts policy') && !str_contains($policyRow,'Synthetic administrator')
    && substr_count($h,'Synthetic administrator')===1, 'Policy approval identifies its source and never attributes the item to the setter');
inbox_check(!str_contains($personalRow,'built-in scripts policy') && str_contains($personalRow,'2 days ago'), 'Personal approval keeps its own evidence');
inbox_check(substr_count($h, 'No item that is switched on would start running.') === 3
    && !str_contains($h, 'name="confirm_running['), 'no starting items means a plain message and no tick box for each choice');
$blocked = $active;
$rejectionNote = 'A person rejected an earlier version, so the built-in scripts policy does not apply. Approve the current version to use it.';
$blocked['script'][1]['state'] = 'stale';
unset($blocked['script'][1]['standing_approval']);
$blocked['script'][1]['history'] = [['id'=>17, 'fingerprint'=>str_repeat('b',64), 'decision'=>'rejected', 'note'=>'', 'decided_at'=>'2026-11-18 12:00:00']];
$blocked['script'][1]['rejection_note'] = $blocked['automation'][1]['rejection_note'] = $rejectionNote;
$h = $run([], $blocked)['html'];
inbox_check(str_contains($item($h, 'script-1'), $rejectionNote) && str_contains($item($h, 'automation-1'), $rejectionNote),
    'both waiting approval cards show why a person must approve the current version');
inbox_check(substr_count($h, '1 script covered in your library') === 2, 'the rejected medium copy is excluded from the library count');
$starts = $fx;
$names = ['a20'=>'Restart <spooler>', 's20'=>'Nightly <cleanup>'];
foreach (range(21, 30) as $id) $names['s' . $id] = 'Nightly task ' . $id;
$starts['starts'] = ['low'=>['s20'=>$names['s20']], 'medium'=>$names];
$h = $run([], $starts)['html'];
inbox_check(substr_count($h, 'No item that is switched on would start running.') === 1
    && !str_contains($h, 'name="confirm_running[off]"'), 'Off has no tick when both broader choices have starts');
inbox_check(str_contains($h, 'I understand that 1 item that is switched on will start running.')
    && str_contains($h, 'name="confirm_running[low]" value="1">'), 'one scheduled task gets the singular sentence and an unchecked choice-specific tick');
preg_match('/<ul id="policy-starts-medium">(.*?)<\/ul>/s', $h, $list);
preg_match_all('/<li>(.*?)<\/li>/', $list[1] ?? '', $rows);
$expectedNames = ['Fix: Restart &lt;spooler&gt;', 'Scheduled task: Nightly &lt;cleanup&gt;'];
foreach (range(21, 28) as $id) $expectedNames[] = 'Scheduled task: Nightly task ' . $id;
inbox_check(str_contains($h, 'I understand that 12 items that are switched on will start running.')
    && $rows[1] === [...$expectedNames, 'and 2 more'], 'one medium list names and escapes the first ten items by kind, then reports the remaining count');
$csv = implode(',', array_keys($names));
inbox_check(str_contains($h, 'name="running_ids[low]" value="s20"') && str_contains($h, 'name="running_ids[medium]" value="'.$csv.'"'),
    'each hidden list carries all its typed keys, including both kinds at ID 20 and the two undisplayed items');
$post = ['action'=>'save_builtin_policy', 'coverage'=>'medium', 'policy_revision'=>'4',
    'confirm_running'=>['low'=>'1'], 'running_ids'=>['low'=>'s20','medium'=>$csv]];
inbox_check($run([], $starts, $post)['save'] === ['medium',4,false,$csv], 'a tick for low does not confirm medium on the actual POST');
$post['confirm_running']['medium'] = '1';
inbox_check($run([], $starts, $post)['save'] === ['medium',4,true,$csv], 'the chosen tick and full rendered ID set reach the setter');
$starts['preview_unavailable'] = true;
$h = $run([], $starts)['html'];
inbox_check(substr_count($h, 'The list of items that would start is unavailable.') === 2
    && substr_count($h, 'No item that is switched on would start running.') === 1, 'an unreadable preview is reported separately from a choice with zero starts');
echo "Approvals inbox: $count checks passed\n";
