<?php
/**
 * patches.php (Updates): runs the real page in a child process behind a synthetic session, with the
 * render and patch libraries stubbed, and checks what an administrator and a technician are shown.
 * No database, no network. Every name here is made up.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$count = 0;
function updates_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }
require_once __DIR__ . '/page_head_standin.php';

$root = sys_get_temp_dir() . '/mp-updates-page-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
copy(__DIR__ . '/../public/patches.php', $root . '/public/patches.php');
$written = ['public/patches.php', 'lib/render.php', 'lib/patch.php', 'lib/client_filter.php', 'run.php'];
$written[] = install_page_help_fixture($root);
// The client filter (lib/client_filter.php, tested on its own in client_filter_test.php): ?client=N is
// one client here, and the chip is a marker.
file_put_contents($root . '/lib/client_filter.php', <<<'PHP'
<?php
function mp_client_filter(?array $clients = null): array {
    $id = $_GET['client'] ?? null;
    $one = is_string($id) && ctype_digit($id) && $id !== '0';
    return ['client' => $one ? ['id' => (int)$id, 'name' => 'Client ' . $id] : null, 'from_memory' => false, 'clients' => []];
}
function mp_client_filter_chip(array $filter, string $page, array $query = [], bool $picker = true): string {
    $GLOBALS['test_chip_query'] = $query;   // the page parameters the chip, its address and the picker keep
    return $filter['client'] !== null ? '<div data-test-chip="' . (int)$filter['client']['id'] . '"></div>' : '<div data-test-picker></div>';
}
PHP);
register_shutdown_function(static function () use ($root, $written): void {
    foreach ($written as $file) @unlink($root . '/' . $file);
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root);
});
file_put_contents($root . '/lib/render.php', <<<'PHP'
<?php
const MP_ASSET_VER = 'synthetic';
function enforce_https(): void {}
function require_login(): array { return $GLOBALS['test_user']; }
function csrf_token(): string { return 'synthetic-csrf'; }
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function mp_nav_icon(string $name): string { return '<svg class="nav-ico" data-icon="' . e($name) . '"></svg>'; }
function layout_header(...$args): void { $GLOBALS['title'] = (string)$args[0]; }
function layout_footer(...$args): void {}
PHP . "\n" . page_head_source());   // the page head and the row of tabs, exactly as lib/render.php prints them
file_put_contents($root . '/lib/patch.php', <<<'PHP'
<?php
function patch_enabled(): bool { return (bool)$GLOBALS['test_on']; }
function patch_compliance_report_or_null(): ?array { $GLOBALS['report_calls']++; return $GLOBALS['test_report']; }
function patch_compliance_report(): array { throw new LogicException('The page must use the read that can report a failure'); }
function patch_fleet(?int $clientId = null): array { $GLOBALS['fleet_calls'][] = $clientId; return []; }
function db(): object { return new stdClass(); }
function patch_restart_overdue(object $pdo, int $at, int $days, ?int $client): array {
    if ($days !== 7) throw new LogicException('Expect a week');
    $unknown = ['agent_id'=>102, 'name'=>'Field <PC>', 'client'=>'Lab & test', 'since'=>null];
    if ($client === 7) return [$unknown];
    return $client !== null && $client !== 12 ? [] : [
        $unknown,
        ['agent_id'=>101, 'name'=>'Lab <PC>', 'client'=>'Client & 12', 'since'=>'2026-11-01 00:00:00'],
    ];
}
PHP);
file_put_contents($root . '/run.php', <<<'PHP'
<?php
$input = json_decode(base64_decode($argv[1]), true, 16, JSON_THROW_ON_ERROR);
$GLOBALS['test_user'] = $input['user'] + ['id' => 1, 'username' => 'synthetic'];
$GLOBALS['test_on'] = $input['on']; $GLOBALS['test_report'] = $input['report']; $GLOBALS['test_fleet'] = $input['fleet'];
$GLOBALS['fleet_calls'] = []; $GLOBALS['report_calls'] = 0; $GLOBALS['title'] = '';
$_GET = $input['get']; $_SERVER['REQUEST_METHOD'] = 'GET';
register_shutdown_function(static function (): void {
    echo "\n__TEST_STATE__" . json_encode(['status' => http_response_code() ?: 200, 'fleet_calls' => $GLOBALS['fleet_calls'], 'report_calls' => $GLOBALS['report_calls'], 'title' => $GLOBALS['title'], 'chip_query' => $GLOBALS['test_chip_query'] ?? null]);
});
require __DIR__ . '/public/patches.php';
PHP);

$site = static fn (string $name, int $devices, int $reporting, int $compliant, int $pending, int $critical, int $reboots, int $critDevices = 0): array =>
    ['site' => $name, 'devices' => $devices, 'reporting' => $reporting, 'avg_compliance' => $reporting > 0 ? 90.0 : null, 'pending' => $pending,
     'critical' => $critical, 'critical_devices' => $critDevices, 'reboots' => $reboots, 'app_updates' => 0, 'compliant' => $compliant];
$client = static fn (int $id, string $name, int $devices, int $reporting, int $compliant, int $pending, int $critical, int $reboots, int $apps, array $sites, int $critDevices = 0): array =>
    ['client_id' => $id, 'name' => $name, 'devices' => $devices, 'reporting' => $reporting, 'pending' => $pending, 'critical' => $critical,
     'critical_devices' => $critDevices, 'reboots' => $reboots, 'app_updates' => $apps, 'compliant' => $compliant,
     'avg_compliance' => $reporting > 0 ? 91.5 : null, 'sites' => $sites];
// Deliberately not in worst-first order: the page has to sort.
$report = [
    $client(7, 'Example Law', 12, 12, 12, 0, 0, 0, 0, [$site('(no site)', 12, 12, 12, 0, 0, 0)]),
    $client(12, 'Harbor Dental', 22, 21, 18, 9, 3, 2, 4, [$site('Main office', 14, 14, 11, 6, 3, 1, 2), $site('Annex', 8, 7, 7, 3, 0, 1)], 2),
    $client(0, '(unassigned)', 2, 1, 1, 0, 0, 0, 0, [$site('(no site)', 2, 1, 1, 0, 0, 0)]),
    $client(5, 'Tanner & <b>Sons</b>', 15, 15, 13, 4, 0, 0, 1, [$site('(no site)', 15, 15, 13, 4, 0, 0)]),
];
/** $rows: null = the fixture above, false = the report read failed, [] = a workspace with no computers. */
$run = static function (string $role, array $get = [], array|false|null $rows = null, bool $on = true) use ($root, $report): array {
    $arg = base64_encode(json_encode(['user' => ['role' => $role, 'tenant_id' => 1], 'get' => $get,
        'report' => $rows === false ? null : ($rows ?? $report), 'fleet' => [], 'on' => $on], JSON_THROW_ON_ERROR));
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php', $arg], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    fclose($pipes[0]); $html = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    if ($err !== '' || !str_contains($html, '__TEST_STATE__')) throw new RuntimeException('Page failed: ' . $err . $html);
    [$html, $state] = explode('__TEST_STATE__', $html, 2);
    return ['html' => $html] + json_decode($state, true, 16, JSON_THROW_ON_ERROR);
};
/** The <tbody> of one client, by a word in its search key. */
$body = static function (string $html, string $key): string {
    if (preg_match('/<tbody data-upd-client[^>]*data-search="[^"]*' . preg_quote($key, '/') . '[^"]*"[^>]*>.*?<\/tbody>/s', $html, $m) !== 1) {
        throw new RuntimeException("No client block for $key");
    }
    return $m[0];
};
$hidden = static fn (string $block): bool => preg_match('/^<tbody[^>]* hidden>/', $block) === 1;

// Administrator: the answer first.
$r = $run('admin');
$h = $r['html'];
updates_check($r['status'] === 200 && $r['title'] === 'Updates', 'The page opens with its title');
updates_check(str_contains($h, 'See which computers are behind on updates and get them installed.'), 'One-line summary under the title');
updates_check(str_contains($h, 'href="patches_export.php"'), 'The CSV export link stays');
updates_check(preg_match('/<button type="button" class="btn-primary" id="ro-add">New update plan<\/button>/', $h) === 1, 'New update plan is the primary button');
updates_check(substr_count($h, 'class="btn-primary"') === 1, 'One filled button in the page head');
updates_check(str_contains($h, '<span class="mp-stat-val">86%</span>') && str_contains($h, '44 of 51 computers have nothing waiting to install. A restart may still be owed.'),
    'Up to date tile: 44 of 51 is 86%, and it says what the figure counts');
updates_check(str_contains($h, '<progress class="upd-meter" max="51" value="44"'), 'Up to date tile has a meter');
updates_check(str_contains($h, '<span class="mp-stat-val">2 <small>computers</small></span>') && str_contains($h, 'at 1 client'), 'Critical tile counts computers, not updates');
updates_check($r['report_calls'] === 1 && $r['fleet_calls'] === [], 'One read feeds the whole page: no query per client');
updates_check(str_contains($h, '<div data-test-picker></div>') && !str_contains($h, 'data-test-chip') && !str_contains($h, 'data-client-filter-note'), 'Every client: the client picker shows in the head, and no filter note');

// The client filter (audit D, D12): one client's row and totals, the chip in the head, plans unchanged.
$f = $run('admin', ['client' => '12']);
$fh = $f['html'];
updates_check(preg_match('/<div class="page-head upd-head"><div class="page-head-copy"><h1>Updates<\/h1><p class="page-sub">[^<]+<\/p><div data-test-chip="12"><\/div><p class="muted small" data-client-filter-note>/', $fh) === 1
    && strpos($fh, 'data-test-chip') < strpos($fh, 'page-head-actions'), 'One client: its chip and the plans note sit in the page head, under the title');
updates_check(substr_count($fh, '<tbody data-upd-client') === 1 && str_contains($body($fh, 'harbor'), 'Harbor Dental'), 'Only that client\'s row is listed');
updates_check($f['chip_query'] === ['tab' => '', 'show' => '', 'q' => ''], 'On a first visit the chip keeps nothing extra: ' . json_encode($f['chip_query']));
$kept = $run('admin', ['client' => '12', 'tab' => 'plans', 'show' => 'needs', 'q' => 'harbor']);
updates_check($kept['chip_query'] === ['tab' => 'plans', 'show' => 'needs', 'q' => 'harbor'], 'The chip, its address and the picker keep the tab, which rows are shown and the search: ' . json_encode($kept['chip_query']));
updates_check(str_contains($fh, '<progress class="upd-meter" max="22" value="18"'), 'The totals are that client\'s: 18 of its 22 computers');
updates_check(str_contains($fh, 'data-client-filter-note>Plans and update rules are shown for every client') && str_contains($fh, 'id="ro-list"') && str_contains($fh, 'id="pr-list"'), 'Plans and rules are still all shown, and the page says so');
updates_check($f['report_calls'] === 1 && $f['fleet_calls'] === [], 'The filter reads nothing more: it narrows the same one read');
$none = $run('admin', ['client' => '99']);
updates_check(substr_count($none['html'], '<tbody data-upd-client') === 0, 'A chosen client with no computers shows no rows, not every client');
updates_check(preg_match('/data-upd-tile="restart">.*?<span class="mp-stat-val">2<\/span>/s', $h) === 1, 'Waiting to restart tile');
updates_check(str_contains($h, 'Waiting more than 7 days') && str_contains($h, 'Lab &lt;PC&gt;')
    && str_contains($h,'Client &amp; 12') && str_contains($h,'2026-11-01') && str_contains($fh,'Lab &lt;PC&gt;')
    && !str_contains($none['html'],'Lab &lt;PC&gt;'), 'The Status list escapes the computer and client, shows the date and honors the client filter');
updates_check(str_contains($h, 'Waiting more than 7 days for a restart (1)') && str_contains($h, 'Start date unknown (1)')
    && str_contains($h, 'Field &lt;PC&gt;') && str_contains($h, 'Lab &amp; test'), 'Unknown starts have a separate count and escaped names');
$unknownOnly = $run('admin',['client'=>'7'],[$client(7,'Sample',1,1,1,0,0,1,0,[])])['html'];
updates_check(str_contains($unknownOnly, 'Start date unknown (1)') && str_contains($unknownOnly,'Field &lt;PC&gt;')
    && !str_contains($unknownOnly, 'Waiting more than 7 days'), 'Unknown dates alone show the card without claiming the week has passed');
updates_check(preg_match('/data-upd-tile="not-reporting">.*?<span class="mp-stat-val">2<\/span>/s', $h) === 1, 'Not reporting tile');
updates_check(str_contains($h, '<strong>2 computers need critical security updates.</strong>') && str_contains($h, 'Start with Harbor Dental.'), 'One callout names where to start');
updates_check(str_contains($h, 'data-upd-callout="critical"') && substr_count($h, 'data-upd-callout=') === 1, 'Exactly one callout');
updates_check(preg_match('/All clients <small>4<\/small>.*Needs updates <small>3<\/small>.*Up to date <small>1<\/small>/s', $h) === 1, 'Filter counts');

// Worst first: critical, then waiting, then anything not confirmed up to date.
$order = array_map(static fn (string $name): int => (int)strpos($h, $name), ['>Harbor Dental</a>', 'Tanner &amp; &lt;b&gt;Sons&lt;/b&gt;</a>', 'Not linked to a client yet</th>', '>Example Law</a>']);
$sorted = $order; sort($sorted);
updates_check(!in_array(0, $order, true) && $order === $sorted, 'Clients are listed worst first');
updates_check(!str_contains($h, '<b>Sons</b>'), 'A client name is escaped');

$harbor = $body($h, 'harbor dental');
updates_check(str_contains($harbor, '<a href="client.php?id=12"'), 'The client name opens the client');
updates_check(str_contains($harbor, '<progress class="upd-meter" max="22" value="18"') && str_contains($harbor, '<span>18 of 22</span>'), 'Row meter: 18 of 22');
updates_check(str_contains($harbor, '<div class="upd-avg">91.5% of updates installed, on average</div>') && !str_contains($harbor, 'title="Average'),
    'The average is text a touch or keyboard user can read, not a hover title');
updates_check(str_contains($harbor, '<span class="tag tag-sev-critical">3</span>'), 'Critical is red only when it is above zero');
updates_check(str_contains($harbor, 'data-label="Not reporting">1</td>'), 'Not reporting is devices minus reporting');
updates_check(str_contains($harbor, 'data-upd-plan="12" data-upd-plan-name="Harbor Dental">Update this client</button>'), 'Update this client carries the client to the plan editor');
updates_check(str_contains($harbor, '>Main office</th>') && str_contains($harbor, '>Annex</th>'), 'Sites stay under their client');
updates_check(substr_count($harbor, 'client.php?id=') === 1, 'Site rows are not links');
$law = $body($h, 'example law');
updates_check(str_contains($law, '<span class="tag tag-done">Up to date</span>') && !str_contains($law, 'data-upd-plan'), 'An up-to-date client shows the tag and no button');
updates_check(!str_contains($law, 'tag-sev-critical') && !str_contains($law, '(no site)') && !str_contains($law, 'upd-site'), 'Zero critical is plain; a single unnamed site is not repeated');
$loose = $body($h, 'not linked to a client yet');
updates_check(!str_contains($loose, 'client.php') && !str_contains($loose, 'data-upd-plan') && str_contains($loose, '>Not reporting</span>'), 'Computers without a client: no link, no plan button, state named');

// Everything the scripts and the guards rely on is still there.
foreach (['id="deploy-plans"', 'id="ro-editor"', 'id="ro-list"', 'id="ro-schedule-list"', 'id="pr-add"', 'id="pr-editor"', 'id="pr-list"',
          'id="ro-name"', 'id="ro-scope-type"', 'id="ro-scope-id"', 'id="ro-window"', 'id="ro-recurrence"', 'id="ro-at"', 'id="ro-dow"',
          'id="ro-dom"', 'id="ro-advance"', 'id="ro-maxfail"', 'class="ro-ring"', 'id="pr-policy-id"', 'id="pr-ring"',
          'id="pr-winget"', 'class="pr-auto"'] as $hook) {
    updates_check(str_contains($h, $hook), "Hook kept: $hook");
}
foreach (['pr-prompt','pr-grace','pr-reboot','reboot_policy','grace_min'] as $removed) {
    updates_check(!str_contains($h, $removed), "No restart control: $removed");
}
updates_check(str_contains($h, 'The update finishes the next time the computer is restarted.'), 'The rule editor explains personal restarts');
foreach (["action: recurrence === 'once' ? 'rollout_create' : 'schedule_create'", "action: 'rollout_status'", "action: 'rollout_rollback'",
          "action: 'rollout_delete'", "action: 'schedule_toggle'", "action: 'schedule_delete'", "action: 'prule_save'", "action: 'prule_delete'"] as $action) {
    updates_check(str_contains($h, $action), "Action still posted: $action");
}
updates_check(!str_contains($h, 'innerHTML'), 'Server text is never written as HTML');

// A failed data load ends in a message with a retry, never in loading rows that stay.
updates_check(preg_match('/id="upd-load-error" role="alert" hidden>.*?Update plans could not be loaded\..*?id="upd-retry">Try again<\/button>/s', $h) === 1, 'Load failure message and Try again button are on the page');
updates_check(str_contains($h, "if (!r.ok) throw new Error('HTTP ' + r.status);") && str_contains($h, '} catch (e) { showLoadError(true); }'), 'A refused or broken reply reaches the failure message');
updates_check(str_contains($h, "\$('ro-list').textContent = '';"), 'The loading rows are removed when loading fails');

// Filter and search also work as plain links, without JavaScript.
$r = $run('admin', ['show' => 'ok']);
updates_check($hidden($body($r['html'], 'harbor dental')) && !$hidden($body($r['html'], 'example law')), 'show=ok keeps only up-to-date clients');
updates_check(preg_match('/class="seg-btn is-on" href="patches\.php\?show=ok"/', $r['html']) === 1, 'The chosen filter is marked');
$r = $run('admin', ['q' => 'ANNEX']);
updates_check(!$hidden($body($r['html'], 'harbor dental')) && $hidden($body($r['html'], 'example law')), 'Search finds a client by one of its sites');
$r = $run('admin', ['q' => 'nothing-matches']);
updates_check(preg_match('/id="upd-table-wrap" hidden>/', $r['html']) === 1 && preg_match('/id="upd-none">No clients match\./', $r['html']) === 1, 'No match says so and offers the way back');
$r = $run('admin', ['show' => 'bogus', 'q' => '"><script>']);
updates_check(preg_match('/class="seg-btn is-on" href="patches\.php"/', $r['html']) === 1 && !str_contains($r['html'], '"><script>'), 'Unknown filter falls back; the search text is escaped');

// The report read failed: never "No computers yet", always a message with a way to try again.
foreach (['admin', 'tech'] as $role) {
    $r = $run($role, [], false);
    updates_check($r['status'] === 200 && str_contains($r['html'], '<strong>Update figures could not be loaded.</strong>')
        && preg_match('/data-upd-report-failed>.*?<a class="btn-sm btn-ghost" href="patches\.php">Try again<\/a>/s', $r['html']) === 1,
        "$role: a failed read shows the failure and a retry");
    updates_check(!str_contains($r['html'], 'No computers yet') && !str_contains($r['html'], 'deploy.php') && !str_contains($r['html'], 'data-upd-tiles')
        && !str_contains($r['html'], 'id="upd-clients"'), "$role: a failed read is not shown as an empty workspace or as zeros");
    updates_check(str_contains($r['html'], 'id="deploy-plans"') && str_contains($r['html'], 'id="upd-retry"'), "$role: the plans section still loads on its own");
}

$r = $run('admin', ['show' => 'needs', 'q' => 'Harbor & "Sons"'], false);
updates_check(str_contains($r['html'], 'href="patches.php?show=needs&amp;q=Harbor+%26+%22Sons%22">Try again</a>'), 'Try again keeps the filter and the search, safely encoded');
$r = $run('admin', ['show' => 'bogus'], false);
updates_check(str_contains($r['html'], 'href="patches.php">Try again</a>'), 'Try again carries nothing when there is no filter or search');

// Technician: same answer, no plan controls (plans are an administrator action today).
$r = $run('tech');
$h = $r['html'];
updates_check($r['status'] === 200 && str_contains($h, '<span class="mp-stat-val">86%</span>'), 'A technician sees the same figures');
updates_check(!str_contains($h, 'id="ro-add"') && !str_contains($h, 'id="ro-editor"') && !str_contains($h, 'id="pr-editor"') && !str_contains($h, 'data-upd-plan='), 'A technician gets no plan or rule controls');
updates_check(str_contains($body($h, 'harbor dental'), '<span class="tag tag-sev-warning">Needs updates</span>'), 'A technician sees the state in place of the button');
updates_check(str_contains($h, '<a href="client.php?id=12"'), 'A technician can still open the client');

// Update management switched off.
$r = $run('admin', [], null, false);
updates_check(str_contains($r['html'], '<strong>Update management is turned off.</strong>') && str_contains($r['html'], '<summary>Administrator details</summary>')
    && str_contains($r['html'], '<code>patch.enabled</code>'), 'Switched off: plain sentence, key name in administrator details');
$r = $run('tech', [], null, false);
updates_check(str_contains($r['html'], 'Update management is turned off.') && !str_contains($r['html'], 'patch.enabled') && !str_contains($r['html'], 'config.php'),
    'A technician is not shown the configuration key');

// No computers at all.
$r = $run('admin', [], []);
updates_check(str_contains($r['html'], '<strong>No computers yet</strong>') && str_contains($r['html'], 'Updates appear here once a computer is connected.')
    && str_contains($r['html'], '<a class="btn-ghost" href="deploy.php">Add computer</a>'), 'Empty state: title, sentence, one button');
updates_check(!str_contains($r['html'], 'data-upd-tiles') && !str_contains($r['html'], 'id="upd-clients"') && !str_contains($r['html'], 'data-upd-report-failed'),
    'Empty state shows no tiles, and is not confused with a failed read');
$r = $run('viewer', [], []);
updates_check(str_contains($r['html'], 'No computers yet') && !str_contains($r['html'], 'deploy.php'), 'Add computer is offered only to the roles the top bar offers it to');

// Nothing has reported: unknown is never shown as up to date.
$silent = [$client(7, 'Example Law', 3, 0, 0, 0, 0, 0, 0, [$site('(no site)', 3, 0, 0, 0, 0, 0)])];
$r = $run('admin', [], $silent);
updates_check(str_contains($r['html'], '<span class="mp-stat-val">0%</span>') && str_contains($r['html'], 'data-upd-callout="no-reports"')
    && str_contains($r['html'], 'No update report yet'), 'No reports: 0% up to date and a plain explanation');
updates_check(!str_contains($body($r['html'], 'example law'), 'tag-done') && str_contains($body($r['html'], 'example law'), '<div class="upd-avg">No average yet</div>'),
    'A silent client is not marked up to date, and has no average');

// Critical updates only on computers that are not linked to a client.
$r = $run('admin', [], [$client(0, '(unassigned)', 2, 2, 0, 5, 4, 0, 0, [$site('(no site)', 2, 2, 0, 5, 4, 0, 2)], 2)]);
updates_check(str_contains($r['html'], '<span class="mp-stat-val">2 <small>computers</small></span>') && str_contains($r['html'], '<span class="upd-tile-note">not linked to a client</span>')
    && str_contains($r['html'], 'They are not linked to a client. Link them so an update plan can reach them.'), 'Unlinked computers are counted, and the callout says what to do');
updates_check(!str_contains($r['html'], '0 <small>updates</small>') && !str_contains($r['html'], 'Start with'), 'The critical tile never reads as a zero when critical updates exist');
$r = $run('admin', [], [$client(12, 'Harbor Dental', 4, 4, 2, 3, 2, 0, 0, [$site('(no site)', 4, 4, 2, 3, 2, 0, 1)], 1),
                        $client(0, '(unassigned)', 2, 2, 0, 5, 4, 0, 0, [$site('(no site)', 2, 2, 0, 5, 4, 0, 2)], 2)]);
updates_check(str_contains($r['html'], '<span class="mp-stat-val">3 <small>computers</small></span>') && str_contains($r['html'], 'at 1 client, and 2 not linked to a client'),
    'Linked and unlinked computers add up in the critical tile');

// Waiting but nothing critical: amber, not red.
$r = $run('admin', [], [$client(5, 'Tanner Engineering', 15, 15, 13, 4, 0, 0, 1, [$site('(no site)', 15, 15, 13, 4, 0, 0)])]);
// The plan form: three steps, the old fields inside them, two presets over the stage boxes.
$ph = $run('admin')['html'];
$form = substr($ph, (int)strpos($ph, '<form id="ro-editor"'), (int)strpos($ph, '</form>', (int)strpos($ph, '<form id="ro-editor"')) - (int)strpos($ph, '<form id="ro-editor"'));
updates_check(preg_match_all('/<h5 class="upd-step-title" id="ro-step-(\d)"><span class="upd-step-n" aria-hidden="true">\d<\/span> ([^<]+)<\/h5>/', $form, $steps) === 3
    && $steps[2] === ['Which computers', 'When', 'How carefully'], 'The plan form asks three things, in order');
$step = static fn(int $n): string => substr($form, (int)strpos($form, 'id="ro-step-' . $n . '"'), ($n < 3 ? (int)strpos($form, 'id="ro-step-' . ($n + 1) . '"') : strlen($form)) - (int)strpos($form, 'id="ro-step-' . $n . '"'));
foreach ([1 => ['id="ro-name"', 'id="ro-scope-type"', 'id="ro-scope-id"'], 2 => ['id="ro-recurrence"', 'id="ro-at"', 'id="ro-at-local"', 'id="ro-dow"', 'id="ro-dom"', 'id="ro-window"', 'id="ro-window-warn"'],
    3 => ['class="ro-preset" value="staged" checked', 'class="ro-preset" value="full"', 'class="ro-preset" value="all"', 'class="ro-ring" value="canary" checked', 'class="ro-ring" value="early"', 'class="ro-ring" value="broad" checked', 'id="ro-advance"', 'id="ro-maxfail"']] as $n => $fields) {
    foreach ($fields as $field) updates_check(substr_count($form, $field) === 1 && str_contains($step($n), $field), "Step $n holds $field, once");
}
updates_check(str_contains($form, '<select id="ro-advance"><option value="60">1 hour</option><option value="240">4 hours</option><option value="1440" selected>1 day</option><option value="4320">3 days</option></select>')
    && str_contains($form, 'id="ro-maxfail" class="upd-narrow" value="20"'), 'The wait between stages is a choice in words that posts minutes; the defaults are 1 day and 20%');
$defaultSummary = 'By default, the plan waits 1 day between stages. It stops when two or more computers fail and they make up at least 20% of a stage or of the whole plan. One failed computer never stops it at this setting.';
$summaryAt = strpos($form, '<p class="muted small upd-safety-line">' . $defaultSummary . '</p>');
updates_check(str_contains($form, '<details class="upd-safety">') && !str_contains($form, '<details class="upd-safety" open') && strpos($form, '<details class="upd-safety">') < strpos($form, 'class="ro-ring" value="canary"')
    && $summaryAt !== false && $summaryAt < strpos($form, '<details class="upd-safety">'), 'The default wait and failure threshold are visible above the closed safety settings');
updates_check(str_contains($form, '<label>App upgrades during<select id="ro-window"><option value="">Any maintenance window for the computer</option>')
    && str_contains($form, '<a class="upd-form-link" href="alerts.php">Set maintenance windows</a>'), 'The app window selector names the default and links to maintenance windows');
updates_check(str_contains($form, 'App upgrades wait until a maintenance window is set.'), 'The editor explains what happens without a window');
updates_check(!str_contains($ph, 'Restarts happen during a maintenance window'), 'No restart schedule is promised');
updates_check(substr_count($form, 'type="submit"') === 1 && str_contains($form, '>Create plan</button>') && !str_contains($form, 'Create and start'), 'One submit: a new plan is still saved, not started');
$script = substr($ph, (int)strrpos($ph, '<script>'));
updates_check(str_contains($script, "const PRESETS = { staged: 'canary,broad', full: 'canary,early,broad', all: 'broad' };") && str_contains($script, "document.querySelectorAll('.ro-ring')).filter(c => c.checked).map(c => c.value)"), 'The presets tick the stage boxes; the boxes are what is posted');
updates_check(str_contains($script, "el('progress', 'upd-meter')") && str_contains($script, "btn('More', 'btn-sm btn-ghost upd-more'") && str_contains($script, 'list.hidden = true;') && str_contains($script, "more.push(btn('Stop',")
    && str_contains($script, "more.push(btn('Roll back stage',") && str_contains($script, "more.push(btn('Delete', 'btn-sm btn-danger', () => ask({ title: 'Delete this plan?', ok: 'Delete plan', danger: true }, () => post({ action: 'rollout_delete'")
    && str_contains($script, "more.push(btn('Stop', 'btn-sm btn-ghost', () => ask({ title: 'Stop this plan?'") && str_contains($script, "() => ask({ title: 'Undo the updates Milepost installed for this stage?'")
    && str_contains($script, "act.appendChild(btn('Start', 'btn-sm btn-primary'") && str_contains($script, "act.appendChild(btn('Pause', 'btn-sm btn-ghost'"), 'A plan row: a meter, Start or Pause in view, Stop, Roll back stage and Delete under More, each still asking first');
// Every question on the page is asked in the shared in-page dialog, and a result is said in the page, never
// in the browser's own box (audit B P11).
updates_check(str_contains($script, "const ask = (q, then) => window.mpConfirm(q).then((yes) => { if (yes) then(); });")
    && preg_match('/(?<![\w.$])(?:window\.)?(?:confirm|alert|prompt)\(/', $script) === 0
    && substr_count($script, '() => ask({ title: ') === 5 && str_contains($ph, '<p class="alert" id="ro-result" role="status" hidden></p>')
    && str_contains($script, "report(Boolean(r && r.ok), r && r.ok ? (r.targets + ' computer(s) queued to roll back.')"),
    'The five questions use the in-page dialog, and a roll-back result is said in the page');
// What a choice says must be what its stages do. A stage reaches only the computers whose own stage is exactly
// that one, and a computer's stage is Everyone ("broad") unless a rule sets another; both are read from the library.
$patchLib = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../lib/patch.php'));
updates_check(str_contains($patchLib, "if (patch_settings_for_agent(\$aid)['ring'] === \$ring) \$out[] = \$aid;") && preg_match("/'ring'\s+=> 'broad',/", $patchLib) === 1,
    'A plan stage reaches only computers set to exactly that stage, and Everyone is the stage a computer has by default');
$said = [
    'staged' => ['Test computers, then Everyone', 'Computers set to Early group are not updated by this plan.'],
    'full'   => ['Test computers, then Early group, then Everyone', 'Computers set to Servers or Skip are left out.'],
    'all'    => ['The Everyone stage only', 'Computers set to Test computers or Early group are not updated by this plan.'],
];
foreach ($said as $value => [$name, $leftOut]) {
    updates_check(preg_match('/class="ro-preset" value="' . $value . '"[^>]*> <span>' . preg_quote($name, '/') . '<small>([^<]*)<\/small>/', $form, $m) === 1 && str_contains($m[1], $leftOut),
        "The choice \"$name\" names its stages and says which computers it leaves out");
}
updates_check(str_contains($ph, 'A plan runs the stages you include, starting with Test computers if selected.')
    && str_contains($ph, 'Windows updates install when the computer is online and finish the next time it is restarted.')
    && str_contains($ph, 'If the computer is already waiting for a restart, further Windows updates wait until then.')
    && str_contains($ph, 'App upgrades wait for a maintenance window.'), 'The plan explains which stages run and when each kind of update starts');
updates_check(!str_contains($form, 'Everyone at once') && !str_contains($form, 'Every computer in the plan is offered') && !str_contains($form, 'Everyone else follows') && !str_contains($form, 'all remaining computers')
    && str_contains($form, 'A plan updates only the computers whose stage is one of the stages ticked here. Workstations start in Everyone. Windows Server computers use Servers unless set to Skip.'),
    'No choice or note promises computers that its stages do not reach');
updates_check(str_contains($ph, 'Windows Server computers use <b>Servers</b> and wait for an admin to start their plan.'),
    'The update rules explain when a Windows Server computer gets updates');
updates_check(str_contains($form, 'class="ro-ring" value="canary" checked') && !str_contains($form, 'class="ro-ring" value="early" checked') && str_contains($form, 'class="ro-ring" value="broad" checked'),
    'The stages ticked when the form opens are the ones it has always opened with');
$techHtml = $run('tech')['html'];
updates_check(!str_contains($techHtml, '<form id="ro-editor"') && !str_contains($techHtml, 'class="ro-preset"'), 'A technician gets no plan form');

updates_check(str_contains($r['html'], 'class="upd-callout is-caution" data-upd-callout="waiting"') && str_contains($r['html'], '<strong>2 computers have updates waiting to install.</strong>')
    && !str_contains($r['html'], 'is-urgent'), 'Waiting updates use the caution callout');

// The page's three parts are one row of tabs (mp_tab_family('updates')), all in the page, ?tab= choosing the one shown.
$panel = static fn(string $html, string $part): string => preg_match('~<div class="upd-panel" data-tab-panel="' . $part . '"( hidden)?>~', $html, $m) === 1 ? (($m[1] ?? '') === '' ? 'shown' : 'hidden') : 'missing';
$parts = static fn(string $html): array => [$panel($html, 'status'), $panel($html, 'plans'), $panel($html, 'rules')];
foreach (['admin', 'tech'] as $role) {
    $status = $run($role)['html'];
    updates_check(str_contains($status, '<nav class="seg mp-tabs" aria-label="Updates"><a class="seg-btn is-on" href="patches.php" data-tab="status" aria-current="page">Status</a>'
        . '<a class="seg-btn" href="patches.php?tab=plans" data-tab="plans">Update plans</a><a class="seg-btn" href="patches.php?tab=rules" data-tab="rules">Update rules</a></nav>')
        && $parts($status) === ['shown', 'hidden', 'hidden'], "$role: the row of tabs opens on Status, the other two parts in the page but not shown");
    $plans = $run($role, ['tab' => 'plans'])['html'];
    updates_check(str_contains($plans, '<a class="seg-btn is-on" href="patches.php?tab=plans" data-tab="plans" aria-current="page">Update plans</a>')
        && substr_count($plans, 'aria-current="page"') === 1 && $parts($plans) === ['hidden', 'shown', 'hidden'], "$role: ?tab=plans shows Update plans and marks it");
    $rules = $run($role, ['tab' => 'rules'])['html'];
    updates_check(str_contains($rules, '<a class="seg-btn is-on" href="patches.php?tab=rules" data-tab="rules" aria-current="page">Update rules</a>')
        && $parts($rules) === ['hidden', 'hidden', 'shown'], "$role: ?tab=rules shows Update rules and marks it");
    updates_check($parts($run($role, ['tab' => 'nonsense'])['html']) === ['shown', 'hidden', 'hidden'] && $parts($run($role, ['tab' => ['plans']])['html']) === ['shown', 'hidden', 'hidden'],
        "$role: any other ?tab= is Status");
}
$admin = $run('admin')['html'];
updates_check(strpos($admin, 'id="ro-add">New update plan</button>') < strpos($admin, 'aria-label="Updates"') && strpos($admin, 'aria-label="Updates"') < strpos($admin, 'data-tab-panel="status"')
    && strpos($admin, 'data-tab-panel="status"') < strpos($admin, 'id="deploy-plans"') && strpos($admin, 'id="deploy-plans"') < strpos($admin, 'id="update-rules"'),
    'The head and its New update plan come first, then the row, then each part with its own card');
updates_check(!str_contains($admin, 'Advanced update settings') && str_contains($admin, 'Each computer\'s stage is set in <a href="patches.php?tab=rules">Update rules</a>.'),
    'Update rules is its own tab, not a fold under the plans, and the plans say where a computer\'s stage is set');

echo "Updates page: $count checks passed\n";
