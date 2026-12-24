<?php
/**
 * Plain words on the fleet screens.
 *
 * Part 1 runs two real pages (Software, Reports) in a child process behind a synthetic session and
 * reads what a person is shown. Part 2 reads the source of the other pages this pass touched: the new
 * words are there, the system words are gone, and every string another test pins is still exactly as
 * it was. No database, no network. Every name here is made up.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$count = 0;
function words_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }
require_once __DIR__ . '/page_head_standin.php';

/* ── Part 1: rendered pages ─────────────────────────────────────────────────────────────────────── */
$root = sys_get_temp_dir() . '/mp-plain-words-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
copy(__DIR__ . '/../lib/software_inventory_view.php', $root . '/lib/software_inventory_view.php');
copy(__DIR__ . '/../lib/client_filter.php', $root . '/lib/client_filter.php');   // the real filter, over the stand-in seam below
$written = ['lib/software_inventory_view.php', 'lib/client_filter.php', 'lib/render.php', 'lib/software.php', 'lib/tenancy.php', 'run.php'];
foreach (['software.php', 'reports.php'] as $page) { copy(__DIR__ . '/../public/' . $page, $root . '/public/' . $page); $written[] = 'public/' . $page; }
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
function csrf_check(): void {}
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function time_ago(?string $stamp): string { return $stamp ? '1h ago' : 'never'; }
function mp_nav_icon(string $name): string { return '<svg></svg>'; }
function layout_header(...$args): void {}
function layout_footer(...$args): void {}
function tenant_require(): int { return 1; }
function db(): PDO { static $p; return $p ??= new PDO('sqlite::memory:'); }
function tenant_query(PDO $p, string $sql, array $args): object {
    return new class { public function fetchAll(): array { return $GLOBALS['test_clients']; } };
}
function cfg(string $key, mixed $default = null): mixed { return $GLOBALS['test_cfg'][$key] ?? $default; }
PHP . "\n" . page_head_source());   // the page head and the row of tabs, exactly as lib/render.php prints them
file_put_contents($root . '/lib/tenancy.php', "<?php\n");
file_put_contents($root . '/lib/software.php', <<<'PHP'
<?php
function software_inventory_computers(): array { return $GLOBALS['test_inventory']; }
function licenses_list(): array { return $GLOBALS['test_licenses']; }
PHP);
file_put_contents($root . '/run.php', <<<'PHP'
<?php
$input = json_decode(base64_decode($argv[1]), true, 16, JSON_THROW_ON_ERROR);
$GLOBALS['test_user'] = ['id' => 1, 'role' => $input['role'], 'tenant_id' => 1];
$GLOBALS['test_inventory'] = $input['inventory'] ?? [];
$GLOBALS['test_clients'] = $input['clients']; $GLOBALS['test_software'] = $input['software']; $GLOBALS['test_licenses'] = $input['licenses'];
$GLOBALS['test_cfg'] = $input['cfg'] ?? [];
$_GET = $input['query'] ?? []; $_SESSION = []; $_SERVER['REQUEST_METHOD'] = 'GET';
require __DIR__ . '/public/' . $input['page'];
PHP);
$run = static function (string $page, string $role, array $data = []) use ($root): string {
    $arg = base64_encode(json_encode($data + ['page' => $page, 'role' => $role, 'clients' => [], 'software' => [], 'licenses' => []], JSON_THROW_ON_ERROR));
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php', $arg], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    fclose($pipes[0]); $html = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    if (proc_close($proc) !== 0 || $err !== '') throw new RuntimeException("$page failed: $err$html");
    return $html;
};

$license = ['id' => 4, 'product' => 'Example PDF Pro', 'vendor' => 'Example Co', 'match_name' => 'PDF Pro', 'seats' => 5, 'seats_used' => 6,
            'expires_at' => null, 'license_key' => '', 'notes' => ''];
$app = ['name' => 'Example Browser', 'publisher' => 'Example Co', 'devices' => 12, 'versions' => ['120.1', '119.0']];
$inventory = [
    ['agent_id'=>1, 'hostname'=>'EXAMPLE-A', 'display_name'=>'', 'client_id'=>10, 'client_name'=>'Example Studio', 'last_seen_at'=>'2026-01-01 10:00:00',
     'data_json'=>json_encode(['software'=>[['name'=>'Example Browser', 'version'=>'120.1'], ['name'=>'example browser', 'version'=>'119.0']]])],
    ['agent_id'=>2, 'hostname'=>'EXAMPLE-B', 'display_name'=>'', 'client_id'=>20, 'client_name'=>'Sample Workshop', 'last_seen_at'=>null,
     'data_json'=>json_encode(['software'=>[['name'=>'Example Browser', 'version'=>'118.0'], ['name'=>'Example Browser Helper', 'version'=>'1']]])],
];
$h = $run('software.php', 'admin', ['licenses' => [$license], 'inventory' => $inventory]);
words_check(str_contains($h, '<th>Counts installs named</th>') && str_contains($h, 'Count installs whose name contains<input name="match_name"'), 'Software: the seat-counting field says what it does');
words_check(!str_contains($h, 'Match text') && !str_contains($h, 'substring'), 'Software: no "match text" or "substring"');
words_check(str_contains($h, '<th>App</th><th>Publisher</th><th>Computers</th><th>Versions</th>'), 'Software: inventory columns say app and computers');
words_check(str_contains($h, 'name="action" value="license_save"') && str_contains($h, 'name="action" value="license_delete"') && str_contains($h, 'name="seats"'), 'Software: both license forms and their fields are unchanged');
words_check(str_contains($h, '<span class="tag tag-sev-critical">6 of 5 used</span>'), 'Software: an over-used license is still red');
words_check(str_contains($h, 'data-sw-search') && str_contains($h, 'name="client" aria-label="Client"') && str_contains($h, '<button class="btn-ghost">Search</button>'),
    'Software: live search retains a server search and client filter');
words_check(str_contains($h, 'software.php?app=Example+Browser') && str_contains($h, 'id="sw-licences" hidden') && str_contains($h, '<summary class="btn-ghost">Add license</summary>'), 'Software: default inventory links to computers and license editor starts closed');
$detail = $run('software.php', 'tech', ['inventory'=>$inventory, 'query'=>['app'=>'Example Browser','client'=>'10']]);
words_check(str_contains($detail, 'EXAMPLE-A') && !str_contains($detail, 'EXAMPLE-B') && str_contains($detail, '120.1, 119.0'), 'Software: exact app drill-in shows versions and only selected client computers');
words_check(str_contains($detail, '1 computer has this app.'), 'Software: duplicate app entries count one computer');
$missing = $run('software.php', 'tech', ['inventory'=>$inventory, 'query'=>['app'=>'Example','client'=>'10']]);
words_check(str_contains($missing, 'No computers report this app'), 'Software: app drill-in is an exact name match, not a substring');
words_check(preg_match('/assets\/css\/fleet-screens\.css\?v=[^"<>]+-fleet\d+"/', $h) === 1, 'Software: the page stylesheet is linked with the shared asset version');
$h = $run('software.php', 'tech', ['licenses' => [$license]]);
words_check(!str_contains($h, 'license_save') && !str_contains($h, 'license_delete'), 'Software: a technician still gets no license forms');
words_check(str_contains($h, '<b>No apps listed yet</b><span>They appear once a computer reports what is installed.</span></div>') && !str_contains($h, '>Clear the search</a>') && !str_contains($h, '>Show all clients</a>'),
    'Software: empty inventory says what will appear, and offers nothing to clear');
// The empty list has four causes. A client with nothing reported, a search with no match, and both at once
// are each said as what they are, and every filter that is on has a link that clears it and keeps the other.
$quiet = $inventory;
$quiet[] = ['agent_id' => 3, 'hostname' => 'EXAMPLE-C', 'display_name' => '', 'client_id' => 30, 'client_name' => 'Quiet <i>Office</i>', 'last_seen_at' => null, 'data_json' => json_encode(['software' => []])];
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'query' => ['client' => '30']]);
words_check(str_contains($h, '<b>No apps reported for Quiet &lt;i&gt;Office&lt;/i&gt;</b><span>No computer of this client has reported what is installed.</span><a class="btn-ghost" href="software.php">Show all clients</a></div>')
    && !str_contains($h, 'No apps listed yet') && !str_contains($h, '>Clear the search</a>') && !str_contains($h, 'Quiet <i>'), 'Software: a client with nothing reported is named, and is not "no apps listed yet"');
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'query' => ['q' => 'zz "nothing" & <b>']]);
words_check(str_contains($h, '<b>No apps match “zz &quot;nothing&quot; &amp; &lt;b&gt;”</b><span>Try a shorter name, or clear the search.</span><a class="btn-ghost" href="software.php">Clear the search</a></div>')
    && !str_contains($h, '>Show all clients</a>'), 'Software: a search with no match has a link that clears it');
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'query' => ['q' => 'Example & Co', 'client' => '30']]);
words_check(str_contains($h, '<b>No apps match “Example &amp; Co” for Quiet &lt;i&gt;Office&lt;/i&gt;</b>')
    && str_contains($h, '<a class="btn-ghost" href="software.php?client=30">Clear the search</a><a class="btn-ghost" href="software.php?q=Example+%26+Co">Show all clients</a></div>'),
    'Software: with both on, each link clears one filter and keeps the other');
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'query' => ['client' => '999']]);
words_check(str_contains($h, '<b>No apps reported for this client</b>') && str_contains($h, '<a class="btn-ghost" href="software.php">Show all clients</a>'), 'Software: a client the list does not know is still told apart from an empty workspace');
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'query' => ['client' => '10']]);
words_check(!str_contains($h, 'class="mp-empty"><span class="mp-empty-ico" aria-hidden="true"><svg></svg></span><b>No apps') && str_contains($h, 'Example Browser'), 'Software: a client with apps shows them, not an empty state');
// The client filter (audit D, D12): one of this MSP's clients gets its chip in the page head, under the title.
$known = [['id' => 10, 'name' => 'Harbor <i>Dental</i>'], ['id' => 30, 'name' => 'Quiet Office']];
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'clients' => $known, 'query' => ['client' => '10', 'q' => 'Example']]);
words_check(preg_match('/<div class="page-head"><div class="page-head-copy"><h1>Software<\/h1><p class="page-sub">Every app installed on your computers, and the licenses you track\.<\/p>'
    . '<div class="client-filter" data-client-filter="10"><span class="client-filter-chip">Client: <b>Harbor &lt;i&gt;Dental&lt;\/i&gt;<\/b><\/span><a class="client-filter-clear" href="software\.php\?client=all&amp;q=Example">Show all clients<\/a><\/div><\/div><\/div>/', $h) === 1,
    'Software: a chosen client is a chip in the page head, its name as text, and Show all clients keeps the search');
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'clients' => $known, 'query' => ['client' => '10', 'tab' => 'licences']]);
words_check(!str_contains($h, 'client-filter'), 'Software: the Licenses tab is not filtered and shows no chip');
$h = $run('software.php', 'tech', ['inventory' => $quiet, 'clients' => $known, 'query' => ['client' => '50']]);
words_check(!str_contains($h, 'client-filter-chip'), 'Software: a client that is not this MSP\'s gets no chip');
$page = static fn (string $rel): string => str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../' . $rel));
// Every empty state on these pages is a title and a sentence with the shared line icon; none uses an emoji or a typed glyph.
foreach (['public/software.php' => 3, 'public/policies.php' => 4, 'public/policy_preview.php' => 1, 'public/automation_approvals.php' => 2] as $file => $expected) {
    $body = $page($file);
    words_check(preg_match_all('/<div class="mp-empty[^"]*"><span class="mp-empty-ico" aria-hidden="true"><\?= mp_nav_icon\(\'[a-z]+\'\) \?><\/span><b>/', $body) === $expected
        && substr_count($body, '<div class="mp-empty') === $expected, "$file: each of its $expected empty states has the shared icon and a title");
    words_check(preg_match('/mp-empty-ico[^>]*>(?!<\?= mp_nav_icon)/', $body) === 0 && preg_match('/&#\d{4,6};<\/span>/', $body) === 0, "$file: no emoji or typed glyph stands in for an icon");
}
words_check(str_contains($page('public/software.php'), "<b>No licenses tracked yet</b><span><?= \$isAdmin ? 'Choose Add license to count seats automatically from installed software.' : 'An administrator can add a license to count its seats from installed software.' ?></span>"),
    'Software: with no licenses, an administrator is told what to do and a technician is told who can');
words_check(str_contains($page('public/policies.php'), '<b>No groups yet</b><span>Create the first one below. A group lets a set of computers inside one client share the same rules.</span>')
    && !str_contains($page('public/policies.php'), 'policy overrides'), 'Policies: the empty groups list says what a group is for in plain words');

$h = $run('reports.php', 'tech', ['clients' => [['id' => 7, 'name' => 'Harbor Dental'], ['id' => 3, 'name' => 'Bayside Realty']]]);
words_check(preg_match('/href="client_report\.php\?id=7" aria-label="View report for Harbor Dental">View report<\/a>/', $h) === 1, 'Reports: the link text is plain words');
words_check(!str_contains($h, '↗'), 'Reports: no arrow typed into link text');
words_check(strpos($h, 'Bayside Realty') < strpos($h, 'Harbor Dental'), 'Reports: clients are still listed by name');
// Compliance packs are an administrator's, and a tab only while that feature is on; anyone else has one list and no row.
$reportClients = ['clients' => [['id' => 7, 'name' => 'Harbor Dental']], 'cfg' => ['compliance' => ['enabled' => true]]];
$tech = $run('reports.php', 'tech', $reportClients + ['query' => ['view' => 'compliance']]);
$adminOff = $run('reports.php', 'admin', ['clients' => $reportClients['clients'], 'query' => ['view' => 'compliance']]);
$adminOn = $run('reports.php', 'admin', $reportClients);
$packs = $run('reports.php', 'admin', $reportClients + ['query' => ['view' => 'compliance']]);
words_check(!str_contains($tech, 'mp-tabs') && !str_contains($tech, 'compliance_pack.php') && str_contains($tech, 'href="client_report.php?id=7"')
    && !str_contains($adminOff, 'mp-tabs') && !str_contains($adminOff, 'compliance_pack.php'),
    'Reports: a technician, or an administrator while compliance packs are off, gets the reports list and no row');
words_check(str_contains($adminOn, '<nav class="seg mp-tabs" aria-label="Reports"><a class="seg-btn is-on" href="reports.php" aria-current="page">Client reports</a>'
        . '<a class="seg-btn" href="reports.php?view=compliance">Compliance packs</a></nav>') && str_contains($adminOn, 'href="client_report.php?id=7"'),
    'Reports: an administrator with compliance packs on sees both tabs, on Client reports');
words_check(str_contains($packs, '<a class="seg-btn is-on" href="reports.php?view=compliance" aria-current="page">Compliance packs</a>')
    && preg_match('/href="compliance_pack\.php\?id=7" aria-label="View compliance pack for Harbor Dental">View compliance pack<\/a>/', $packs) === 1
    && !str_contains($packs, 'client_report.php'), 'Reports: Compliance packs lists each client\'s compliance pack instead');

/* ── Part 2: source of the other pages ──────────────────────────────────────────────────────────── */
$src = static function (string $rel): string {
    $text = file_get_contents(__DIR__ . '/../' . $rel);
    if ($text === false) throw new RuntimeException("Cannot read $rel");
    return str_replace("\r\n", "\n", $text);
};
/** [file, strings that must be there, strings that must be gone] */
$pages = [
    ['public/policies.php',
        ["mp_page_head('Policies', [", "<?= mp_tabs('Policies', mp_tab_family('policies', \$user), 'policies.php?tab=' . \$tab) ?>", '<h3>Rule sets</h3>', '<option value="global">All computers</option>', '<option value="device">Computer</option>',
         "its client's, then the one for all computers. Block lists are the exception: they add up, and a closer rule set can never remove a block set above it.",
         '<h3>Computer groups</h3>', '<div class="row-actions pol-actions">', 'assets/css/fleet-screens.css'],
        ['strongest wins', 'Policy documents', 'Scope type', 'Everyone (global)', 'effective-policy preview', ' beats ', '<h3>Device groups</h3>', '(<code>deny</code>)']],
    ['public/policy_preview.php',
        ["layout_header('Rules for this computer'", "mp_page_head('Rules for this computer', [", "mp_page_head('Rules for a computer', [", '>See rules</a>', '<th>Setting</th><th>Value</th><th>Set by</th></tr>',
         '<td><?= e(pv_setting_label((string)$path)) ?>', '<td><?= e(pv_value_plain((string)$path, $val)) ?></td>', 'Combined from: ',
         "its client's, then the one for all computers.", 'the level above keeps the credit.', '<summary>Technical details: stored setting names</summary>',
         'Replaces a rule from higher up', '<summary>Technical details</summary>', '<h3>Rules this computer gets</h3>',
         'Milepost could not read the rule sets just now', 'Block lists add up on the way down.'],
        ['Effective policy', 'Inheritance chain', 'Effective values', '>overridden<', '>inherited<', 'Platform default', '>server-only<',
         'Rules in effect', 'No rule sets are stored', 'title="Server-side setting', ' beats ', '<th>Note</th>', 'union of:', '<td><code><?= e($path) ?></code>',
         '<td><?= e(policy_leaf_display($val)) ?></td>']],
    ['public/baselines.php',
        ["'anomalous' => 'Unusual'", "'elevated' => 'Higher than normal'", "'insufficient' => 'Still learning'", 'usual range', 'It is never counted as healthy.'],
        ['the dispatch cron opens', 'Baselines need hourly', '> anomalous</span>', 'stays anomalous']],
    ['public/security.php',
        ['<th>Protection</th><th>Managed by Milepost</th>', '<dt>Bitdefender app version</dt>', "'linked' => 'Managed by Milepost'", 'Protection reports could not be read.'],
        ['<th>Security report</th>', '<th>Milepost link</th>', 'BEST version</dt>', 'No endpoints match', 'Security evidence could not be read', 'refusing this reader']],
    ['public/network.php',
        ["mp_page_head('Network', ['summary' => 'Choose a client to see its network sources.']);", 'Network scanning is turned off', '>Add to', '>Sign in with', '>Gateway</span>', 'No online computer on this network to run a scan',
         '\'s own account, then a prompt at <?= e($sender[\'hostname\'] ?: \'the sending computer\') ?></option>'],
        ['<h2>Network discovery</h2>', 'muted">enroll under', 'muted">auth', 'console prompt', '>gw<', 'no online agent on this network', ' node<']],
    ['public/script_library.php',
        ['Scripts built in to Milepost, and scripts other Milepost companies have shared.', "'Shared by another Milepost company'", '<h4>Script</h4>', '<summary>Technical details</summary>', 'Save a private copy for your company',
         "mp_script_library_source_nav(\$view)"],
        ['immutable script publications', 'Frozen script body', 'between tenants', 'private tenant copy', "\$tabKey ? ' active'"]],
    ['public/client_report.php',
        [' report</h2>', 'Print or save as PDF', '<th>Computer</th><th>Site</th><th>Status</th><th>Updates waiting</th>', '<h3>Your computers</h3>', "'This report covers '", 'id="cr-short-title">In short</h3>',
         '<h3>What we watched for</h3>', '<h3>Updates</h3>', 'Prepared <span data-cr-date="<?= e(gmdate(\'Y-m-d\TH:i:s\Z\', $report[\'generated_ts\'])) ?>"><?= e(gmdate(\'j F Y\', $report[\'generated_ts\'])) ?></span>', '<details class="cr-staff no-print">',
         '<th>Most frequent alerts</th>', "e(cr_rule_name((string)\$tr['rule_key']))", 'out of the',
         'Created <span data-utc="<?= e(gmdate(\'Y-m-d H:i\', $report[\'generated_ts\'])) ?>">'],
        ['Executive report', 'Print / PDF', 'Live board', "UTC · Milepost by", '</b> devices</span>', '<h3>Devices</h3>', 'hourly buckets per device',
         'Most frequent alert rules', "<td><?= e(\$tr['rule_key']) ?></td>", 'No devices to report on']],
    ['public/automation.php',
        ["layout_header('Scripts and fixes'", "mp_page_head('Scripts and fixes', [", 'Fixes Milepost runs for you, on a timer or when an alert opens.',
         'run a saved fix on a timer.', 'run a saved fix when an alert opens.', "'Risk not set'", "'PowerShell'", '<summary>Safety limits</summary>',
         'It does not check afterwards whether the alert cleared.', "' minutes on each computer'", "' times a day in total'", 'data-local-time="', 'with your own time beside each one',
         '<h3>Alert-triggered fixes</h3>', "'automation' => 'Alert-triggered fixes'",
         // the four tabs, the one status per row, and the buttons that used to sit behind "Advanced"
         "<?= mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), \$tab, 'fx-tabs') ?>",
         "'Waiting for approval'", "'Rejected'", "'Off'", "'Paused by server setting'", "'Cannot run'", "return \$st('on', 'On', 'tag-st-resolved', '');",
         '<b>Nothing runs by itself yet</b><span>Pick a ready-made fix and choose when it should run.</span>', '>Browse ready-made fixes</a>',
         'data-new="sc">New scheduled task</a>', 'data-new="au">New alert-triggered fix</a>', '>New script</a>', '>Use this fix</button>', '">Schedule</a>',
         ' paused on this Milepost server.</strong>', 'They start running when your administrator turns them on.', '>Administrator details</a>',
         " . ' scheduled tasks and alert-triggered fixes are') ?> waiting for approval.</strong>", '>Review approvals</a>', '<option value="device">Computer</option>',
         "'healed' => ['Fixed', 'tag-st-resolved']", "'not_healed' => ['Not fixed', 'tag-st-open']", "['Checking', 'tag-st-acked']", "'done' => ['Ran, result not checked', '']",
         '<li><a href="automation_review.php">Safety review</a>', '<li><a href="script_audit.php">Script audit</a>', '<li><a href="automation_closeout.php">Playbooks &amp; activity</a>'],
        ['<h2>Automatic Fixes</h2>', "layout_header('Automatic Fixes'", 'Times are shown in UTC', 'alarm clocks', 'smoke-alarm', '">Event-driven fixes:',
         'Automatic fixes triggered by alerts', "'Event automations'", '<div class="seg mp-sectionnav"', 'Legacy trigger', 'circuit <?=', 'tenant max',
         'Current master switches', 'On this page:', '<summary>Advanced:', 'Outcome-verified v2', 'V2 blocked', 'Legacy substring trigger', 'v2 eligible', "'Healed'",
         'On but blocked by approval', '>Device</option>', "'approval: '", 'Version-bound production approval', ' min · circuit ', '/hour · online within',
         '🧭', '🎉', '📄', '⏰', '🩹', 'mp-empty-ico', '>Save this fix</button>', '(legacy)', 'Dispatched']],
    ['public/automation_approvals.php',
        ["'summary' => 'Nothing runs by itself until someone approves the exact version shown here. Approving does not turn anything on.',",
         "'assistant' => 'Script assistant (AI)', 'script' => 'Script', 'schedule' => 'Scheduled task', 'automation' => 'Alert-triggered fix'",
         "'waiting' => 'Waiting for you', 'approved' => 'Approved', 'rejected' => 'Rejected'", '<b>Nothing is waiting for approval</b>'],
        ['👉', '👀', 'seatbelt', '(event-driven)', 'Automation Assistant (AI)', 'Needs your OK', 'is a singleton feature', 'production-approved only when',
         'legacy trigger; alert recovery is not tracked', 'the dispatcher will not run it', 'never part of the fingerprint', 'Show script body', 'On but blocked by approval']],
    ['public/automation_assistant.php', ["layout_header('Script assistant'", "mp_page_head('Script assistant'"], ["layout_header('Automation Assistant'", "mp_page_head('Automation Assistant'", '<h2>Automation Assistant</h2>']],
    ['public/automation_review.php',
        ['<h3>Alert-triggered fixes — review matrix</h3>', "'event' => 'Alert-triggered fixes master switch'", '<b>Ready for production use</b>', "? 'Yes' : 'No' ?>",
         '<td><b><?= e($glabel) ?></b></td>'],
        ['Event automatic fixes', 'Event-automation master switch', '<b>Production ready</b>', "? 'true' : 'false' ?>", "e('switch: ' . \$g['key'])", "e(\$g['key'])"]],
    ['public/script_audit.php',
        ['<th>Times&nbsp;run</th>', '<b>Ready for production use</b>', '<td class="muted small"><?= (int)$s[\'run_count\'] ?></td>'],
        ['<th>Version</th>', '<b>Production ready</b>', " run<?= (int)\$s['run_count'] === 1"]],
    // The internal phase name is gone from what people read (owner's decision, 2026-11-09): the pages say
    // whether automatic fixes are switched on and what has to happen before they are.
    ['public/automation_review.php',
        ["e('Review only — this page approves nothing and turns nothing on')", '<b>Review status</b>', "['On · not yet signed off', 'tag-st-acked']", "=> ['Runs if approved', 'tag-st-acked']",
         'The master switches below show whether scheduled tasks and alert-triggered fixes are switched on.',
         'the item and the script it runs must both be approved for their current versions on the Automation Approvals page',
         '“Runs if approved”: the task and the master switch are on, so it runs whenever the task and the script it runs are both approved for their current versions. This page does not read approvals; the Automation Approvals page shows them.',
         "['Off · nothing on it can run', '']", "=> ['No · turned off', '']", "=> ['No · master switch is off', 'tag-st-acked']",
         'A switch that is Off stops everything that depends on it: nothing on it can run, and nothing on it can be turned on.',
         '<th>Switch</th><th>Can it run?</th>', '“Switch” is the task’s own on/off setting.', '<th>Alert-triggered&nbsp;fix</th><th>Computer</th>', "e('No alert-triggered fixes.')"],
        ['Phase 4A: Review required', 'Phase 4A status', 'Phase 4A-unverified', 'It does not complete Phase 4A', 'Server setting <code>', 'Can run ·', 'its current version must be approved',
         'Individually Off', 'Contained by master switch', 'Off · contained', 'Only once approved', 'once approved”', 'it cannot dispatch', 'prevents that execution path', '<th>Device</th>', 'event automatic fixes', 'utomatic fix']],
    ['public/automation_closeout.php',
        ["e('Review only — this page approves nothing and turns nothing on')", 'Scripts and fixes shows whether scheduled tasks and alert-triggered fixes are switched on.', 'the same risk signals as the Script safety audit',
         'the item and the script it runs must both be approved for their current versions on the Automation Approvals page'],
        ['Phase 4A: Review required', 'It does not complete Phase 4A', 'Phase 4A.5 risk-signal catalogue', 'its current version must be approved']],
    ['public/script_audit.php',
        ["e('Review only — this page approves nothing and turns nothing on')", '<b>Review status</b>', 'Scripts and fixes shows whether scheduled tasks and alert-triggered fixes are switched on.',
         'the item and the script it runs must both be approved for their current versions on the Automation Approvals page'],
        ['Phase 4A: Review required', 'Phase 4A status', 'It does not complete Phase 4A', 'its current version must be approved']],
    ['public/automation.php',
        ["e('has its own master switch')", 'This switch is a server setting that only an administrator can change; turning it on remains a release decision.'],
        ["e('switch: ' . \$it['gate'])", '<code>automation.enabled</code>', '<code>automation.scheduled_enabled</code>']],
    ['public/automation_approvals.php', ['The assistant still needs its own master switch', "'. It is ' . (ai_enabled() ? 'switched on' : 'switched off') . '.'",
         "\$tech[] = ['Master switch, server setting', 'ai.enabled'];", '<details class="mp-adv ap-tech"><summary>Technical details</summary>'],
        ['<code>ai.enabled</code> stays a separate switch', '(ai.enabled on)', '(ai.enabled off)', '<code>ai.enabled</code>']],
    ['public/automation_assistant.php', ['An administrator can turn it on in the server settings.'], ['Administrator: set <code>ai.enabled</code>']],
    ['public/baselines.php', ['is <b>off</b>: unusual readings appear here and nowhere else.'], ['(no <code>alerts.baseline</code> configured)', 'anomalies appear here']],
    ['public/patches.php', ["+ ' (custom stage)' : '—');"], []],
    ['public/policy_preview.php', ["array_map(static fn (\$c): string => pv_scope_label((string)\$c, null, \$names), \$src['contributors'])"], ["e(implode(', ', \$src['contributors']))"]],
    ['lib/automation_review.php', ["'On, not yet signed off'", "'Off — nothing that depends on it can run'",
         'What depends on it still runs only after approval on the Automation Approvals page, and a scheduled task or alert-triggered fix must also be turned on itself.',
         'The master switch is off: nothing that depends on it can run, and an item that depends on it cannot be turned on.', "return 'All computers';", 'Global scope — applies to all computers; requires explicit review.'],
        ["Phase 4A-unverified'", 'not a Phase 4A production approval', 'so this path can run', 'this execution path', "return 'All devices';", 'applies to all devices']],
    ['lib/automation.php', ['built in but not yet approved for production use', 'Still not signed off for production.',
         "'label'     => 'Scheduled tasks',", "'label'     => 'Alert-triggered fixes',", "'label'     => 'Script assistant',",
         'so a scheduled task can run once it is turned on and both it and its script have approval for their current versions.',
         'so an alert-triggered fix can run once it is turned on and both it and its script have approval for their current versions.',
         "'schedule' => 'scheduled tasks', 'automation' => 'alert-triggered fixes'];"],
        ['Phase 4 is installed in code', 'Phase 4A-unverified', '(Phase 4A.5)', '(Phase 4A.8)', 'until the Phase 4A audit', 'so the dispatcher can run', 'no schedule can dispatch',
         'Event-driven automatic fixes', 'AI Automation Assistant', "'event automations'", 'scheduled-script master switch']],
    ['lib/automation_closeout.php', ['reusing the risk signals of the Script safety audit'], ['the Phase 4A.5 signal catalogue']],
    ['lib/scripts.php', ['doing so is a release decision, not a sign-off for production.', 'A scheduled task cannot be turned on while the Scheduled tasks master switch is off.',
         'An alert-triggered fix cannot be turned on while the Alert-triggered fixes master switch is off.'],
        ['not a Phase 4A sign-off', 'event-automation master switch', 'scheduled-script master switch', 'utomatic fix']],
    // One name for one thing: nothing on these pages or in the text they print says "automatic fix" or "event-driven" any more.
    ['public/automation_approvals.php', ["'automation' => 'Alert-triggered fix'"], ['utomatic fix', 'vent-driven']],
    ['public/automation_closeout.php', ['<th>Alert-triggered&nbsp;fix</th><th>Computer</th>'], ['utomatic fix', '<th>Device</th>']],
    ['public/script_audit.php', ['an enabled schedule or alert-triggered fix'], ['utomatic fix']],
    ['lib/guide.php', ['Save alert-triggered fix'], ['utomatic fix']],
    // The assistant uses the same name. None of these lines is part of the prompt whose hash an approval
    // records: that is ai_system_prompt() and the diagnostics prompts in lib/ai.php, not the chat prompt.
    ['lib/westy.php', ['or alert-triggered fix is saved', 'scheduled tasks, alert-triggered fixes, and alert rules', 'An alert-triggered fix applies to exactly one place — one computer,'],
        ["or automatic fix is saved", "scheduled tasks, automatic fixes,", "'An automatic fix applies", 'one device, one group']],
    ['public/api/assistant_apply.php', ["json_err('The alert-triggered fix did not save: '"], ['The automatic fix did not save']],
    ['public/assets/js/westy.js', ["isAutomation ? 'Alert-triggered fix: ' :"], ["'Automatic fix: '"]],
    ['lib/automation_approval.php', ["'schedule' : 'alert-triggered fix'"], ['utomatic fix']],
    ['lib/automation_closeout.php', [], ['utomatic fix']],
    ['lib/script_audit.php', [], ['utomatic fix']],
    ['public/compliance_pack.php', [], ['Live board']],
    // From the screenshot reviews of 2026-11-10: values read as words, and a chip on a phone is a 44px target.
    ['public/script_catalog.php', ['<?= e(ucfirst((string)$e0[\'risk_level\'])) ?> risk</span>', '<summary>Show the script ('], ['">risk: <?=', 'Show script body (']],
    ['public/compliance_pack.php', ['.stat-pills a.pill,.stat-pills button.pill{display:inline-flex;align-items:center;min-height:44px;', '</b> computers</span>'], ['</b> devices</span>']],
    ['public/bitdefender.php', ["layout_header('Protection'"], ["layout_header('Bitdefender'"]],
    ['lib/bitdefender_workspace_view.php', ['<h1>Protection</h1>', 'Provided by <img class="bd-vendor-logo"', 'alt="Bitdefender"', "mp_tabs('Protection sections'"], ['<h1><img', 'aria-label="Bitdefender workspace"', 'class="bd-tabs"']],
    ['lib/unifi_account_view.php', ['UniFi is not set up on this Milepost server yet.'], ['additive database migration']],
    ['public/repair_reconciliation.php', ['class="btn-primary">Record ended'], ['class="btn">']],
    // the rows of tabs Scripts and fixes and Policies share with their other screens (mp_tab_family())
    ['lib/render.php', ["['Runs by itself', 'automation.php', null, 'runs']", "['Fix library', 'automation.php?tab=library', null, 'library']",
        "['Activity', 'automation.php?tab=activity', null, 'activity']", "['Safety checks', 'automation.php?tab=safety', null, 'safety']",
        "['Groups', 'policies.php?tab=groups']", "['Rule sets', 'policies.php?tab=policies']", "['Assignments', 'policies.php?tab=assignments']"],
        ["'Automatic Fixes'", "'Fix List'"]],
];
foreach ($pages as [$file, $present, $gone]) {
    $text = $src($file);
    foreach ($present as $s) words_check(str_contains($text, $s), "$file should say: $s");
    foreach ($gone as $s) words_check(!str_contains($text, $s), "$file should no longer say: $s");
}

// A server setting name is for administrators only, and only inside a closed "Technical details" fold:
// never in a sentence everyone reads.
$folds = [
    'public/automation_review.php'    => "<?php if ((\$user['role'] ?? '') === 'admin'): ?>",
    'public/automation.php'           => '<?php if ($isAdmin): ?>',
    'public/automation_assistant.php' => "<?php if ((\$user['role'] ?? '') === 'admin'): ?>",
    'public/baselines.php'            => "<?php if (\$bacfg === null && (\$user['role'] ?? '') === 'admin'): ?>",
];
foreach ($folds as $file => $adminCheck) {
    $text = $src($file);
    $n = preg_match_all('~(\S[^\n]*)\n\s*<details class="mp-adv">\n\s*<summary>Technical details: server setting names</summary>.*?</details>~s', $text, $m);
    words_check($n === 1, "$file has one closed Technical details fold for the setting names");
    words_check(!str_contains($m[0][0], '<details class="mp-adv" open'), "$file: the fold starts closed");
    words_check(str_contains($m[0][0], '<code>'), "$file: the fold names the setting");
    if ($adminCheck !== null) words_check(trim($m[1][0]) === $adminCheck, "$file: the fold is shown to administrators only");
    else words_check(str_contains($text, '$user = require_admin();'), "$file is an administrators-only page");
    $outside = str_replace($m[0][0], '', $text);
    foreach (['<code>ai.enabled</code>', '<code>ai.api_key</code>', '<code>automation.', '<code>alerts.', "['key']) ?></code>", "['gate']) ?></code>", "'switch: '"] as $raw) {
        words_check(!str_contains($outside, $raw), "$file shows no setting name outside the fold: $raw");
    }
}

// The two areas the owner renamed on 2026-11-10: every page that names them uses the new name. Each page
// leads back to Scripts and fixes by its crumb (mp_page_head(), D4b), never a Back link; the Fix library's
// pages and the safety checks' pages also show the Scripts and fixes row of tabs, with their tab marked.
$rowOf = ['script_catalog.php' => 'library', 'script_library.php' => 'library', 'automation_closeout.php' => 'safety',
    'automation_review.php' => 'safety', 'script_audit.php' => 'safety'];
foreach (['automation_approvals.php', 'automation_closeout.php', 'automation_review.php', 'script_audit.php', 'script_catalog.php',
          'script_library.php', 'script_library_publish_review.php'] as $file) {
    $text = $src('public/' . $file);
    // (an empty Approvals list still offers its one button back, as before; the head's own Back button is gone)
    words_check(str_contains($text, "'crumbs' => [['Scripts and fixes', 'automation.php']") && !str_contains($text, 'class="btn-sm btn-ghost" href="automation.php">Back to Scripts and fixes'),
        "$file links back to Scripts and fixes by its crumb");
    if (isset($rowOf[$file])) words_check(str_contains($text, "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), '" . $rowOf[$file] . "')"),
        "$file shows the Scripts and fixes row with its tab marked");
    words_check(!str_contains($text, 'Back to Automatic Fixes'), "$file no longer says Back to Automatic Fixes");
}
words_check(str_contains($src('public/security.php'), "'crumbs' => [['Protection', 'bitdefender.php']]"), 'Detailed reports leads back to Protection, by its crumb');
// Computer security: the head figures are tiles and the filter is one-click choices. The nine filter values
// the page accepts are the nine it offers, each once; a figure whose report is not complete is never a number.
$sec = $src('public/security.php');
words_check(preg_match("/\\\$filterOptions = \[([^\]]+)\];/", $sec, $accepted) === 1 && preg_match("/\\\$filterGroups = \[(.*?)\n      \];/s", $sec, $offered) === 1, 'Computer security: the accepted and the offered filters can be read');
preg_match_all("/'([a-z_]+)'/", $accepted[1], $acceptedKeys); preg_match_all("/'([a-z_]+)' => '/", $offered[1], $offeredKeys);
$sortedAccepted = $acceptedKeys[1]; $sortedOffered = $offeredKeys[1]; sort($sortedAccepted); sort($sortedOffered);
words_check($sortedAccepted === $sortedOffered && count($offeredKeys[1]) === 9 && $offeredKeys[1][0] === 'all', 'Computer security offers exactly the nine filters it accepts, each once, starting with All computers');
words_check(!str_contains($sec, '<select name="filter">') && !str_contains($sec, 'class="stat-pills"') && !str_contains($sec, '</b> endpoint evidence</span>') && !str_contains($sec, '</b> incident evidence</span>'),
    'The filter drop-down and the pills, with their "evidence" labels, are gone');
words_check(str_contains($sec, "\$params = array_filter(['filter' => \$value === 'all' ? '' : \$value, 'q' => \$query], static fn (string \$v): bool => \$v !== '');")
    && str_contains($sec, "<?php if (\$filter !== 'all'): ?><input type=\"hidden\" name=\"filter\" value=\"<?= e(\$filter) ?>\"><?php endif; ?>"), 'A filter choice keeps the search, and a search keeps the filter');
words_check(str_contains($sec, '<small><?= count(mp_security_gateway_filter_endpoints($endpoints, $query, $value)) ?></small>') && str_contains($sec, '<?php if (is_array($endpoints)): ?>' . "\n" . '    <div class="sec-filters">'),
    'Each choice shows its count from the same filter the list uses, and no choices are drawn when the list could not be read');
words_check(substr_count($sec, '<span class="mp-stat-val sec-na">Not available</span>') === 4 && str_contains($sec, "\$inventoryKnown = \$summary['endpoint_status']['state'] === 'complete';")
    && str_contains($sec, "\$incidentsKnown = \$summary['incident_status']['state'] === 'complete';") && str_contains($sec, 'Threat incident report: <?= e(mp_security_gateway_component_label('),
    'A figure whose report is not complete reads "Not available" with the report\'s state');
words_check(str_contains($sec, '<section class="card security-computers" id="security-computers">') && str_contains($sec, "\$filterUrl('current')") && str_contains($sec, "\$filterUrl('attention')")
    && str_contains($sec, 'security.css?v=<?= e(MP_ASSET_VER) ?>-sec4'), 'The two figures that have a list open it, filtered');

// Strings other tests pin stay exactly as they were. Changing any of them is the owner's decision.
$pinned = [
    'public/automation.php'           => ["? 'All set!' : ('Setting up \"'", '<h3>Scheduled tasks</h3>', 'Stop guiding me',
                                          'Alert-triggered fixes: master switch is ON.', 'Alert-triggered fixes: master switch is OFF.',
                                          'Scheduled tasks: master switch is ON.', 'Scheduled tasks: master switch is OFF.',
                                          'Milepost will not substitute one for you', "' data-confirm=\"' . e('Turn this ' . \$kind . ' on?') . '\"'"],
    'public/automation_approvals.php' => ['Approve this version', 'Confirm reject', "? 'All set!' : ('Setting up \"'"],
    'public/script_catalog.php'       => ["? 'All set!' : ('Setting up \"'"],
    'public/baselines.php'            => ['no <code>alerts.baseline</code> configured', 'alerting</b> is <b>on</b>', "layout_header('Baselines'"],
    'public/security.php'             => ["mp_page_head(\$providerName === '' ? 'Detailed reports' : \"Detailed reports: {\$providerName}'s own account\", [", "layout_header('Detailed reports'", 'pattern="QUICK SCAN"', "hash_equals('QUICK SCAN', \$confirmation)"],
    // the Fix library's pages are called what their tab is called (D4b)
    'public/script_library.php'       => ["mp_page_head('Fix library', [", "layout_header('Fix library'", '<dt>Publication</dt>', '<dt>Publisher</dt>'],
    'public/script_catalog.php'       => ["mp_page_head('Fix library', [", "layout_header('Fix library'"],
];
foreach ($pinned as $file => $strings) {
    $text = $src($file);
    foreach ($strings as $s) words_check(str_contains($text, $s), "$file must still say: $s");
}

// Nothing that decides or acts moved: the same gates and handlers are in place.
foreach ([
    'public/policies.php'              => ['$user = require_admin();', "\$action === 'policy_save'", "\$action === 'assign_add'", 'csrf_check();'],
    'public/policy_preview.php'        => ['require_admin()', 'policy_agent_etag($effective)'],
    'public/network.php'               => ["\$action === 'scan_now'", "\$action === 'wol_send'", "in_array(\$action, ['cred_add', 'cred_delete', 'deploy', 'lan_install_review', 'lan_install_confirm'], true) && !\$isAdmin", 'csrf_check();'],
    'public/security.php'              => ["in_array(\$role, ['admin', 'tech'], true)", 'csrf_check();', "\$action !== 'quick_scan'"],
    'public/automation.php'            => ["\$action === 'schedule_toggle'", "\$action === 'automation_toggle'", 'if (!$isAdmin) {', 'csrf_check();'],
    'public/automation_approvals.php'  => ['require_admin()', 'csrf_check();'],
    'public/client_report.php'         => ["['admin','tech']"],
    'public/repair_reconciliation.php' => ['require_admin()', 'csrf_check();'],
] as $file => $strings) {
    $text = $src($file);
    foreach ($strings as $s) words_check(str_contains($text, $s), "$file keeps: $s");
}

/* ── Phone: stacked tables carry the same labels as their column headings ───────────────────────── */
// On a phone these tables become labelled rows. The labels are set by column in the stylesheet, so
// this keeps every label equal to the heading of the column it stands in for.
$stackCss = $src('public/assets/css/fleet-screens.css');
foreach ([
    'fs-network' => 'public/network.php', 'fs-pv' => 'public/policy_preview.php', 'fs-lic' => 'public/software.php', 'fs-inv' => 'public/software.php',
    'fs-sec' => 'public/security.php', 'fs-groups' => 'public/policies.php', 'fs-members' => 'public/policies.php',
    'fs-rulesets' => 'public/policies.php', 'fs-assign' => 'public/policies.php',
    'fs-runs' => 'public/automation.php', 'fs-activity' => 'public/automation.php',
] as $class => $file) {
    $page = $src($file);
    words_check(preg_match('/<table class="[^"]*\bfleet-stack ' . $class . '"[^>]*>\s*<thead><tr>(.*?)<\/tr><\/thead>/s', $page, $m) === 1, "$file has one stacked table $class");
    preg_match_all('/<th[^>]*>(.*?)<\/th>/s', $m[1], $ths);
    $heads = array_map(static fn (string $h): string => trim(str_replace('&nbsp;', ' ', strip_tags($h))), $ths[1]);
    preg_match_all('/\.' . preg_quote($class, '/') . ' td:nth-child\((\d+)\)\{--fs-label:"([^"]*)"\}/', $stackCss, $labels, PREG_SET_ORDER);
    words_check($labels !== [], "$class has labels in the stylesheet");
    foreach ($labels as [, $n, $label]) {
        words_check(($heads[(int)$n - 1] ?? null) === $label, "$class column $n is labelled \"$label\" like its heading \"" . ($heads[(int)$n - 1] ?? 'missing') . '"');
    }
    words_check(preg_match('/assets\/css\/fleet-screens\.css\?v=<\?= e\(MP_ASSET_VER\) \?>-fleet\d+"/', $page) === 1, "$file links the stylesheet that stacks it, with the shared asset version");
}
$updatesCss = $src('public/assets/css/updates.css');
$updatesPage = $src('public/patches.php');
foreach (['upd-t-plans', 'upd-t-sched', 'upd-t-rules'] as $class) {
    words_check(preg_match("/el\\('table', 'grid mini upd-stack " . $class . "'\\)[^\\n]*\\n\\s*\\[([^\\]]*)\\]\\.forEach/", $updatesPage, $m) === 1, "patches.php builds the stacked table $class");
    $heads = array_map(static fn (string $h): string => trim($h, " '"), explode(',', $m[1]));
    preg_match_all('/\.' . preg_quote($class, '/') . ' td:nth-child\((\d+)\)\{--fs-label:"([^"]*)"\}/', $updatesCss, $labels, PREG_SET_ORDER);
    words_check($labels !== [], "$class has labels in the stylesheet");
    foreach ($labels as [, $n, $label]) {
        words_check(($heads[(int)$n - 1] ?? null) === $label, "$class column $n is labelled \"$label\" like its heading");
    }
}
foreach ([$stackCss, $updatesCss] as $sheet) {
    // 1150px, not a phone width: with the navigation rail showing, a card is about 410px narrower than the
    // window, so a table that stopped stacking at 780px was cut off in every window up to about 1150px.
    words_check(preg_match('/@media\(max-width:1150px\)\{\s*\.grid\.(fleet|upd)-stack\{display:block;/', $sheet) === 1, 'Tables stack in every window too narrow for them, rail included');
    words_check(preg_match('/@media\(max-width:780px\)\{\s*\.grid\.(fleet|upd)-stack\{/', $sheet) === 0, 'The stack rule no longer stops at phone width');
    // A stacked cell is one row of a small table (label, value), so the label column is as wide as the
    // longest label and a label can never wrap into the row below it.
    words_check(preg_match('/tbody tr\{display:table;width:100%;/', $sheet) === 1 && preg_match('/tbody td\{display:table-row;/', $sheet) === 1,
        'A stacked cell is a row: its label and its value keep their own line');
    words_check(preg_match('/tbody td::before\{content:var\(--fs-label\);display:table-cell;width:1%;padding-right:14px;white-space:nowrap;/', $sheet) === 1,
        'A stacked label is never wrapped');
    words_check(!str_contains($sheet, 'position:absolute;left:0;top:5px;width:39%'), 'No stacked label is positioned over its row any more');
    words_check(preg_match('/tbody td \.tag\{white-space:normal;/', $sheet) === 1, 'A status tag in a stacked row wraps before it runs past its column');
    words_check(preg_match('/\{display:table-caption;caption-side:top;/', $sheet) === 1
        && str_contains($sheet, '{display:table-caption;caption-side:bottom;padding:2px 0 10px;border-bottom:1px solid var(--line)}'),
        'The name of a stacked row sits above it and its buttons below it, full width');
}
// The other tables that were cut off between a phone and a wide desktop (measured at 820 to 1280px).
$securityCss = $src('public/assets/css/security.css');
words_check(preg_match('/@media\(max-width:1150px\)\{\s*\.security-table-wrap\{overflow-x:visible\}\s*\.security-table-wrap table\{min-width:0\}/', $securityCss) === 1,
    'Computer security: the list drops its minimum width wherever it stacks');
words_check(!str_contains($updatesCss, '.upd-avg{margin-top:2px;font-size:12.5px;line-height:1.4;color:var(--ink-3);font-variant-numeric:tabular-nums;white-space:nowrap}'),
    'Updates: the average line may wrap inside a client card');
words_check(str_contains($src('public/assets/css/bitdefender.css'), '@media(max-width:860px){.bd-computer-directory table,.bd-computer-directory tbody{display:block}'),
    'Protection: the computer list stacks before its card is too narrow');
words_check(str_contains($src('public/assets/css/bitdefender.css'), '.bd-computer-directory td{display:block;min-width:0;border:0;padding:0!important;overflow-wrap:break-word}'),
    'Protection: a computer name in the stacked list keeps whole words');
words_check(str_contains($stackCss, '.fx-actions{white-space:nowrap}') && str_contains($stackCss, '@media(max-width:1240px){.fx-actions{white-space:normal}'),
    'Scripts and fixes: row buttons wrap before the table runs past the page');
words_check(substr_count($src('public/automation.php'), '<td class="fx-actions">') === 4 && !str_contains($src('public/automation.php'), '<td style="white-space:nowrap">'),
    'Scripts and fixes: every row-button cell uses that rule');
words_check(str_contains($stackCss, '.mp-cat label input[type="checkbox"]{flex:0 0 17px;'), 'The catalog checkbox keeps its size when a name wraps');
words_check(preg_match('/assets\/css\/fleet-screens\.css\?v=<\?= e\(MP_ASSET_VER\) \?>-fleet\d+"/', $src('public/script_catalog.php')) === 1, 'The catalog page links that rule');
// No page links the fleet stylesheet with a hand-kept number: a later edit must reach browsers by itself.
foreach (['automation.php', 'network.php', 'policies.php', 'policy_preview.php', 'script_catalog.php', 'security.php', 'software.php'] as $file) {
    words_check(preg_match('/fleet-screens\.css\?v=\d/', $src('public/' . $file)) === 0, "$file does not pin the fleet stylesheet to a fixed number");
}

/* ── Part 3: the display helpers, run for real ──────────────────────────────────────────────────── */
// The three helpers live in page files, so they are lifted out by name and run here with the one
// library function and constant they use (same tag and same behaviour as lib/policy.php).
const MP_POLICY_LIST_TAG = "\x00mpL\x00";
function policy_leaf_display(string|int|float|bool|null $leaf): string
{
    if (is_string($leaf) && strncmp($leaf, MP_POLICY_LIST_TAG, strlen(MP_POLICY_LIST_TAG)) === 0) return substr($leaf, strlen(MP_POLICY_LIST_TAG));
    if ($leaf === null) return 'null (explicitly cleared)';
    return is_bool($leaf) ? ($leaf ? 'true' : 'false') : (string)$leaf;
}
$lift = static function (string $file, string $name) use ($src): void {
    if (preg_match('/^function ' . preg_quote($name, '/') . '\(.*?^}\n/ms', $src($file), $m) !== 1) throw new RuntimeException("$name not found in $file");
    eval($m[0]);
};
$lift('public/policy_preview.php', 'pv_setting_label');
$lift('public/policy_preview.php', 'pv_value_plain');
// pv_setting_group() reads the page's own list of rule-set settings, so that constant is lifted with it.
words_check(preg_match('/^const PV_RULE_SET_KEYS = \[.*?\n\];/ms', $src('public/policy_preview.php'), $ruleSetKeys) === 1, 'The rules page keeps its list of rule-set settings');
eval($ruleSetKeys[0]);
$lift('public/policy_preview.php', 'pv_setting_group');
// Rules for this computer: every setting has one group, and a key the page does not know is kept, under "Other settings".
foreach ([
    'patch_settings.ring' => 'updates', 'patch_settings.reboot.grace_min' => 'updates', 'patch_settings.winget.auto_upgrade' => 'updates',
    'metrics_interval_s' => 'monitoring', 'monitor_services' => 'monitoring', 'monitor_processes' => 'monitoring', 'monitor_event_logs' => 'monitoring',
    'alert_dependency.gateway_device' => 'monitoring', 'sensor_av_posture.enabled' => 'monitoring', 'sensor_usb_storage.interval_minutes' => 'monitoring',
    'thresholds.cpu.warn' => 'alerts', 'thresholds.disk.crit' => 'alerts', 'thresholds.offline' => 'alerts',
    // Not written by a rule set, the alert rules or the update rules: no group may send the reader to a page that cannot change them.
    'services' => 'other', 'offline_after_min' => 'other', 'sensor' => 'other', 'sensors_all' => 'other', 'thresholdsx.cpu' => 'other',
    'allow_remote' => 'remote', 'allowed_tools' => 'remote', 'deny' => 'remote', 'auto_approve_tiers' => 'remote', 'max_blast_radius' => 'remote',
    'something_new' => 'other', 'something.new.nested' => 'other', 'patch_settingsx' => 'other', 'denylist' => 'other',
] as $key => $group) {
    words_check(pv_setting_group($key) === $group, "Rules for this computer: $key is shown under $group");
}
$pv = $src('public/policy_preview.php');
words_check(str_contains($pv, "str_starts_with(\$path, 'patch_settings.reboot.')")
    && str_contains($pv, 'unset($leaves[$path], $sources[$path])')
    && !str_contains($pv, 'Wait before a restart') && !str_contains($pv, 'Only if needed'),
    'Rules for this computer hides the stored restart settings and their sources');
words_check(preg_match("/const PV_GROUPS = \[\n    'updates'    => \['Updates', 'patches\.php', 'Change update rules'\],\n    'alerts'     => \['Alert levels', 'alerts\.php', 'Change alert rules'\],\n    'monitoring' => \['Monitoring', 'policies\.php\?tab=assignments', 'Change rule sets'\],\n    'remote'     => \['Remote control and tools', 'policies\.php\?tab=assignments', 'Change rule sets'\],\n    'other'      => \['Other settings', '', ''\],\n\];/", $pv) === 1,
    'Rules for this computer: a group is what one page writes, and Other settings has no link');
// The link to Policies is only on settings a rule set may hold: the page's two lists are the library's list.
words_check(preg_match("/^function policy_admin_authorable_keys\(\): array\n\{\n    return (\[[^\]]+\]);\n\}/m", $src('lib/policy_admin.php'), $authorable) === 1
    && preg_match("/const PV_RULE_SET_KEYS = \[\n    'monitoring' => (\[[^\]]+\]),\n    'remote'     => (\[[^\]]+\]),\n\];/", $pv, $shown) === 1, 'Both lists of rule-set settings can be read');
$keys = static function (string $list): array { preg_match_all("/'([a-z0-9_]+)'/", $list, $m); sort($m[1]); return $m[1]; };
// The page names every rule-set setting except the sensors, which it knows by prefix (one sensor's name may
// appear only in the files its own guard allows, and this test is not one of them). So: every key the page
// names is one a rule set may hold; every key a rule set may hold that the page does not name is a sensor;
// and every sensor the rule-set validator accepts is one a rule set may hold.
$named = $keys($shown[1] . $shown[2]);
$unnamed = array_values(array_diff($keys($authorable[1]), $named));
words_check(array_diff($named, $keys($authorable[1])) === [] && array_intersect($keys($shown[1]), $keys($shown[2])) === [] && count($keys($authorable[1])) === 13 && count($named) === 10,
    'Every setting the rules page sends to Policies by name is one a rule set may hold, each in one group');
words_check(count($unnamed) === 3 && array_filter($unnamed, static fn (string $k): bool => strncmp($k, 'sensor_', 7) !== 0) === [],
    'The only rule-set settings the page does not name are the three sensors');
words_check(preg_match_all("/^\s+case '(sensor_[a-z0-9_]+)':/m", $src('lib/policy_admin.php'), $validated) === 3 && array_diff($validated[1], $keys($authorable[1])) === [],
    'Every sensor the rule-set validator accepts is one a rule set may hold, so the sensor prefix can go to Policies');
words_check(preg_match('/rw_[a-z]/', $pv) === 0 && preg_match('/rw_[a-z]/', (string)file_get_contents(__FILE__)) === 0, 'The rules page and this test name no sensor that is kept to its own files');
foreach ($keys($authorable[1]) as $key) words_check(in_array(pv_setting_group($key), ['monitoring', 'remote'], true), "A rule set may hold $key, so it is under a group that links to Policies");
words_check(str_contains($src('lib/policy_admin.php'), 'are deliberately NOT writable through this path') && pv_setting_group('thresholds.cpu.warn') !== 'monitoring' && pv_setting_group('patch_settings.ring') !== 'monitoring',
    'Alert levels and update settings are not rule-set settings, and are not shown as if they were');
words_check(str_contains($src('public/alerts_action.php'), "'thresholds'") && str_contains($src('public/patches.php'), "action: 'prule_save'"), 'The Alerts page writes alert levels and the Updates page writes update rules');
words_check(str_contains($pv, '$grouped = array_fill_keys(array_keys(PV_GROUPS), []);') && str_contains($pv, 'foreach ($leaves as $path => $val) $grouped[pv_setting_group((string)$path)][$path] = $val;')
    && str_contains($pv, 'if ($groupLeaves === []) continue;'), 'Every setting the computer gets is put in one group, and an empty group is not drawn');
words_check(str_contains($pv, '<div class="pv-group-head"><h4><?= e($groupName) ?></h4><?php if ($groupHref !== \'\'): ?><a class="btn-sm btn-ghost" href="<?= e($groupHref) ?>"><?= e($groupChange) ?></a><?php else: ?><span class="muted small">Not changed on the Updates, Alerts or Policies page</span><?php endif; ?></div>'),
    'A group has one link to the page that changes it, or says that none of the three pages does');
words_check(str_contains($pv, "<span class=\"tag<?= (string)\$src['scope'] === 'default' ? '' : ' tag-sev-info' ?>\"><?= e(pv_scope_label((string)\$src['scope'], \$src['scope_id'] ?? null, \$names)) ?></span>")
    && str_contains($pv, '<div class="small muted">Replaces a rule from higher up</div>'), '"Set by" is a tag, plain for the Milepost default; a replaced rule is said in words under it');
words_check(str_contains($pv, "<?php if (\$groupKey === 'other'): ?>") && str_contains($pv, '<div class="small muted">Stored as <code><?= e((string)$path) ?></code></div>'), 'A setting under Other settings shows its stored name');
words_check(str_contains($pv, '<p class="pv-path" aria-label="Where this computer belongs">') && !str_contains($pv, '<h3>Where this computer belongs</h3>') && !str_contains($pv, '<th>Level</th><th>Name</th>')
    && str_contains($pv, "'Not linked to a client'") && str_contains($pv, 'so nothing is set at that level.'), 'Where the computer belongs is one line, and a level it does not have is said once');
words_check(substr_count($pv, '<code><?= e($etag) ?></code>') === 1 && strpos($pv, '<code><?= e($etag) ?></code>') > strpos($pv, '<h3>Rules this computer gets</h3>'), 'The version of the rules is still on the page, once, under Technical details');
words_check(substr_count($pv, '<a class="btn-sm btn-ghost" href="policy_preview.php?agent_id=') === 1 && !str_contains($pv, 'method=') && !str_contains($pv, 'onclick'), 'The page still has no form and no script: the links are plain links');
$lift('public/client_report.php', 'cr_rule_name');
$lift('public/client_report.php', 'cr_duration');
$lift('public/client_report.php', 'cr_in_short');
// The client report: a length of time in words, and the opening summary, which leaves out what it does not know.
foreach ([[0.4, 'under a minute'], [1.0, '1 minute'], [1.4, '1 minute'], [42.4, '42 minutes'], [89.4, '89 minutes'], [90.0, '1.5 hours'], [120.0, '2 hours'], [1500.0, '25 hours'], [2879.0, '48 hours'], [2880.0, '2 days'], [5040.0, '3.5 days']] as [$minutes, $words]) {
    words_check(cr_duration($minutes) === $words, "Client report: $minutes minutes reads \"$words\"");
}
$fleet = ['devices' => 22]; $patch = ['enabled' => true, 'reporting' => 22, 'compliant' => 18]; $alerts = ['opened' => 15, 'resolved' => 14, 'still_open' => 1, 'mttr_minutes' => 42.3];
words_check(cr_in_short($fleet, $patch, $alerts) === 'This report covers 22 computers. 18 are fully up to date. 14 of 15 issues were resolved, in 42 minutes on average. 1 issue is still open.', 'Client report: the summary with every figure known');
words_check(cr_in_short($fleet, ['reporting' => 20] + $patch, $alerts) === 'This report covers 22 computers. 18 of the 20 that reported are fully up to date. 14 of 15 issues were resolved, in 42 minutes on average. 1 issue is still open.', 'It says so when not every computer reported its updates');
words_check(cr_in_short(['devices' => 1], ['enabled' => true, 'reporting' => 1, 'compliant' => 1], ['opened' => 1, 'resolved' => 1, 'still_open' => 0, 'mttr_minutes' => 0.2]) === 'This report covers 1 computer. 1 is fully up to date. 1 of 1 issue was resolved, in under a minute on average.', 'One of each reads as one');
words_check(cr_in_short($fleet, ['enabled' => false, 'reporting' => 22, 'compliant' => 22], $alerts) === 'This report covers 22 computers. 14 of 15 issues were resolved, in 42 minutes on average. 1 issue is still open.'
    && cr_in_short($fleet, ['enabled' => true, 'reporting' => 0, 'compliant' => 0], $alerts) === 'This report covers 22 computers. 14 of 15 issues were resolved, in 42 minutes on average. 1 issue is still open.', 'Update reporting off, or nobody reported: updates are not mentioned, never "0 are up to date"');
words_check(cr_in_short($fleet, $patch, ['opened' => 0, 'resolved' => 0, 'still_open' => 0, 'mttr_minutes' => null]) === 'This report covers 22 computers. 18 are fully up to date.', 'No issue opened, or the list could not be read: issues are not mentioned, never "no issues"');
words_check(cr_in_short($fleet, $patch, ['opened' => 3, 'resolved' => 0, 'still_open' => 3, 'mttr_minutes' => null]) === 'This report covers 22 computers. 18 are fully up to date. 0 of 3 issues were resolved. 3 issues are still open.', 'Nothing resolved: no average is invented');
words_check(cr_in_short(['devices' => 0], $patch, $alerts) === '' && cr_in_short([], [], []) === '', 'No computers: no summary at all');
// The four review points. (3) "monitored" is a count of computers whose readings arrived, or it is not said.
$none = ['opened' => 0];
words_check(cr_in_short($fleet, [], $none) === 'This report covers 22 computers.' && cr_in_short($fleet, [], $none, ['available' => false, 'devices_full' => 22]) === 'This report covers 22 computers.',
    'Client report: with no figure for readings, nothing is said about monitoring');
words_check(cr_in_short($fleet, [], $none, ['available' => true, 'devices_full' => 15, 'devices_partial' => 7, 'devices_none' => 0]) === 'This report covers 22 computers. All of them sent monitoring data in this period.'
    && cr_in_short($fleet, [], $none, ['available' => true, 'devices_full' => 15, 'devices_partial' => 4, 'devices_none' => 3]) === 'This report covers 22 computers. 19 of them sent monitoring data in this period.'
    && cr_in_short(['devices' => 1], [], $none, ['available' => true, 'devices_full' => 1]) === 'This report covers 1 computer. It sent monitoring data in this period.',
    'Only the computers that sent readings are said to have sent them');
words_check(!str_contains($src('public/client_report.php'), 'are monitored') && !str_contains($src('public/client_report.php'), 'is monitored'), 'The report never says a computer is monitored because it is in the list');
// (2) "fully up to date" leaves out a computer that still owes a restart.
words_check(cr_in_short($fleet, ['installed_restart_pending' => 3] + $patch, $none) === 'This report covers 22 computers. 15 are fully up to date. 3 more have their updates installed and need a restart.'
    && cr_in_short($fleet, ['installed_restart_pending' => 1] + $patch, $none) === 'This report covers 22 computers. 17 are fully up to date. 1 more has its updates installed and needs a restart.'
    && cr_in_short($fleet, ['installed_restart_pending' => 99] + $patch, $none) === 'This report covers 22 computers. 0 are fully up to date. 99 more have their updates installed and need a restart.',
    'A computer waiting for a restart is not "fully up to date"; it is said apart, and the count never goes below zero');
$crPage = $src('public/client_report.php');
words_check(str_contains($crPage, "\$upToDate = \$updatesKnown ? max(0, (int)\$pt['compliant'] - \$restartOwed) : 0;") && str_contains($crPage, '<progress class="cr-meter" max="<?= (int)$pt[\'reporting\'] ?>" value="<?= $upToDate ?>"')
    && str_contains($crPage, '<b><?= $upToDate ?></b> up to date') && !str_contains($crPage, "<?= (int)\$pt['compliant'] ?></b> up to date"), 'The tile, its bar and the Updates line use the same count');
words_check(str_contains($src('lib/client_report.php'), "if ((int)(\$p['pending_count'] ?? 0) === 0 && (int)(\$p['reboot_pending'] ?? 0) === 1) \$patch['installed_restart_pending']++;"), 'The pure report counts nothing-waiting-but-restart-owed computers');
// (1) "none" and "could not be read" are told apart.
words_check(str_contains($crPage, '} catch (Throwable $e) { $alerts = []; $alertsRead = false; }') && str_contains($crPage, '$alertsRead = true;')
    && str_contains($crPage, "<?php elseif (!\$alertsRead): ?>\n      <span class=\"mp-stat-val cr-na\">Not available</span><span class=\"cr-tile-note\">Couldn't read issues for this period</span>")
    && str_contains($crPage, '<span class="mp-stat-val cr-na">None recorded</span><span class="cr-tile-note">No issues recorded in this period</span>')
    && str_contains($crPage, "<p class=\"cr-line\">Couldn't read issues for this period. That is not the same as none.</p>") && !str_contains($crPage, 'no issue was opened'),
    'A failed read of the issues says so; an empty list says "No issues recorded", never that none was opened');
// (4) the date is the reader's, not UTC's.
words_check(str_contains($crPage, "var when = document.querySelector('[data-cr-date]');") && str_contains($crPage, "when.textContent = at.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });")
    && substr_count($crPage, 'data-cr-date=') === 1, '"Prepared" is shown as a date in the reader\'s own time zone, with the UTC date as the fallback');
$cr = $src('public/client_report.php');
words_check(!str_contains(cr_in_short($fleet, $patch, $alerts), 'We ') && !str_contains($cr, 'We resolved'), 'The report does not claim the provider resolved what may have cleared by itself');
words_check(str_contains($cr, '$brand = mp_brand_descriptor($user);') && str_contains($cr, '<img class="cr-logo" src="<?= e((string)$brand[\'src\']) ?>" alt="<?= e((string)$brand[\'alt\']) ?>">'), 'The provider\'s logo is in the report itself, so it prints');
words_check(str_contains($cr, '<?php if ($upToDatePct !== null): ?>') && str_contains($cr, '<span class="mp-stat-val cr-na">Not available</span><span class="cr-tile-note">no update report in this period</span>')
    && str_contains($cr, '<?php if ($al[\'mttr_minutes\'] !== null): ?>') && str_contains($cr, '<span class="mp-stat-val cr-na">None recorded</span>'), 'A figure that is not known is "Not available" or "None recorded", never a zero');
$staffAt = strpos($cr, '<details class="cr-staff no-print">');
words_check($staffAt !== false && strpos($cr, 'Monitoring data received') > $staffAt && strpos($cr, '<h3>Agent versions</h3>') > $staffAt && strpos($cr, 'mp_westy_opportunities_render(') > $staffAt
    && strpos($cr, '<h3>Your computers</h3>') < $staffAt && !str_contains(substr($cr, 0, $staffAt), 'Agent version'), 'Monitoring data, agent versions and suggestions are for staff: closed on screen and not printed');
words_check(str_contains($cr, '<div class="cr-controls no-print">') && str_contains($cr, 'id="mp-print-btn"') && str_contains($cr, 'client-report.css?v=<?= e(MP_ASSET_VER) ?>-report2'), 'The period and Print are staff controls that do not print');
$crCss = $src('public/assets/css/client-report.css');
words_check(str_contains($crCss, '@media(max-width:600px){' . "\n" . '  table.grid.cr-computers thead{position:absolute;') && str_contains($crCss, 'table.grid.cr-computers td:nth-child(2)::before{content:"Site: "}')
    && str_contains($crCss, 'table.grid.cr-computers td:nth-child(4)::before{content:"Updates waiting: "}') && str_contains($src('public/client_report.php'), '<table class="grid mini cr-computers">'),
    'Client report: on a phone the computers are a list with a label on each figure, not a table that scrolls sideways');
words_check(str_contains($crCss, '.cr-page{max-width:820px;margin:0 auto}') && str_contains($crCss, '@media print{') && str_contains($crCss, '.cr-page a{color:inherit;text-decoration:none}')
    && preg_match('/#[0-9a-f]{3,6}\b(?!bbb)/i', str_replace('#bbb', '', $crCss)) === 0, 'The report has a reading width, prints computer names as plain text, and uses the shared colours');
$list = static fn (array $items): string => MP_POLICY_LIST_TAG . json_encode($items);

foreach ([
    'metrics_interval_s' => 'How often the computer sends its readings', 'allow_remote' => 'Remote control allowed', 'deny' => 'Blocked tools',
    'thresholds.cpu.warn' => 'Processor alert: warning at', 'thresholds.disk.crit' => 'Disk alert: critical at',
    'patch_settings.auto_approve' => 'Updates installed automatically', 'offline_after_min' => 'Offline alert after',
    'something_new.sub_key' => 'Something new, sub key',
] as $path => $label) {
    words_check(pv_setting_label($path) === $label, "Setting name for $path: " . pv_setting_label($path));
}
foreach ([
    ['allow_remote', true, 'Yes'], ['allow_remote', false, 'No'], ['deny', $list([]), 'None'], ['allowed_tools', $list(['cmd', 'powershell']), 'cmd, powershell'],
    ['auto_approve_tiers', $list(['read']), 'Checks that change nothing'], ['auto_approve_tiers', $list(['read', 'mutate']), 'Checks that change nothing, Actions that change the computer'],
    ['metrics_interval_s', 60, 'Every 60 seconds'], ['thresholds.cpu.warn', 90, '90%'], ['offline_after_min', 30, '30 minutes'],
    ['max_blast_radius', 1, '1 at a time'], ['patch_settings.ring', 'canary', 'Test computers'], ['patch_settings.ring', 'server', 'Servers'],
    ['patch_settings.auto_approve', $list(['SecurityUpdates', 'CriticalUpdates']), 'Security, Critical'], ['services', $list(['Spooler']), 'Spooler'],
    ['anything', null, 'Cleared'], ['anything', 'as stored', 'as stored'],
] as [$path, $value, $plain]) {
    words_check(pv_value_plain($path, $value) === $plain, "Value for $path: " . pv_value_plain($path, $value));
}
foreach ([
    'cpu_pct' => 'Processor use too high', 'disk_pct:C:' => 'Disk C: almost full', 'disk_free_gb:D:' => 'Disk D: low on free space', 'offline' => 'Computer offline',
    'patch_reboot' => 'Restart needed to finish updates', 'svc_running:Spooler' => 'Service stopped: Spooler', 'svc_running' => 'A watched service stopped',
    'av_rtp_enabled' => 'Antivirus real-time protection off', 'custom_backup_age:nas' => 'Custom check: backup age nas', 'brand_new_rule' => 'Brand new rule',
    'bitdefender_threat' => 'Threat found by Bitdefender',
] as $key => $name) {
    words_check(cr_rule_name($key) === $name, "Alert name for $key: " . cr_rule_name($key));
}
foreach (['cpu_pct', 'disk_pct:C:', 'thresholds.cpu.warn', 'metrics_interval_s'] as $raw) {
    words_check(!str_contains(cr_rule_name($raw) . pv_setting_label($raw), '_'), "No stored key leaks through for $raw");
}

// Release fixes, 2026-11-10. The measured proof that the Updates table fits its card is
// updates_table_fit_browser_test.mjs; these keep the rules it depends on from drifting back.
$updatesSheet = $src('public/assets/css/updates.css');
words_check(!preg_match('/\.upd-table tbody th\{[^}]*min-width:(1[6-9]\d|[2-9]\d\d)px/', $updatesSheet), 'Updates: the client name cell has no floor wider than a name needs (200px made the table wider than its card)');
words_check(!str_contains($updatesSheet, '.upd-table thead th:first-child{width:'), 'Updates: no column of the clients table is given a share of the width');
words_check(str_contains($updatesSheet, '.upd-table thead th{border-bottom:0;white-space:normal;'), 'Updates: a two-word heading may wrap');
words_check(preg_match('/\.upd-avg\{[^}]*white-space:nowrap/', $updatesSheet) === 0, 'Updates: the average line may wrap');
// The switch between the table and the cards follows the card's own width (a container query), in the
// card's own font, never the window's width: the same card is narrower with the navigation rail showing.
// A browser without container queries (before 2023) never applies the cards rule: it keeps the table at
// every width and scrolls it sideways inside its own frame (.upd-table-wrap is overflow-x:auto). That is
// accepted; the page never scrolls sideways, and the check below keeps the frame's scrolling in place.
words_check(str_contains($updatesSheet, '.upd-table-wrap{position:relative;overflow-x:auto;'), 'Updates: without container queries the table still scrolls inside its own frame');
words_check(str_contains($updatesSheet, '.upd-fit{container-type:inline-size;container-name:updclients;min-width:0}'), 'Updates: the card measures its own width');
words_check(preg_match('/@container updclients \(max-width:calc\(300px \+ 84ch\)\)\{\s*\.upd-table-wrap\{overflow:visible\}/', $updatesSheet) === 1,
    'Updates: clients become cards when the card is narrower than the table needs, with room to spare');
words_check(preg_match('/@media\([^)]*\)\{\s*\.upd-table-wrap\{overflow:visible\}/', $updatesSheet) === 0, 'Updates: the switch no longer depends on the window width');
words_check(str_contains($updatesSheet, '.upd-table tbody th{font-weight:600;text-align:left;overflow-wrap:anywhere;min-width:140px}'),
    'Updates: a client name may break anywhere once it is down to its floor, so one long word cannot widen the table');
words_check(preg_match('/<div class="upd-fit">\n\s*<div class="upd-table-wrap" id="upd-table-wrap"/', $src('public/patches.php')) === 1
    && substr_count($src('public/patches.php'), 'class="upd-fit"') === 1, 'Updates: the clients table sits in the box its width is measured on');
$fleetSheet = $src('public/assets/css/fleet-screens.css');
words_check(str_contains($fleetSheet, '.sw-search .sw-search-field input[type="search"]{width:100%;margin:0;padding-left:34px !important}'),
    'Software: the search text starts clear of the magnifier, whatever the shell rule for text boxes says');
words_check(str_contains($src('public/policies.php'), "<label>Move to group\n            <select name=\"group_id\">") && !str_contains($src('public/policies.php'), "<label>Group\n            <select name=\"group_id\">"),
    'Policies: the group picker says what it does, so a stacked row is not labelled "Group" twice');
words_check(substr_count($src('public/automation_review.php'), '<td class="review-col-state"><span class="tag <?= e($cClass) ?>"><?= e($cLabel) ?></span></td>') === 2,
    'Automation safety review: both "can it run" cells may wrap their tag');
foreach (['patches.php' => 'updates.css?v=<?= e(MP_ASSET_VER) ?>-updates11', 'software.php' => 'fleet-screens.css?v=<?= e(MP_ASSET_VER) ?>-fleet5',
          'security.php' => 'fleet-screens.css?v=<?= e(MP_ASSET_VER) ?>-fleet5', 'policies.php' => 'fleet-screens.css?v=<?= e(MP_ASSET_VER) ?>-fleet5',
          'automation_review.php' => 'review-tables.css?v=<?= e(MP_ASSET_VER) ?>-review7', 'automation_closeout.php' => 'review-tables.css?v=<?= e(MP_ASSET_VER) ?>-review7',
          'script_audit.php' => 'review-tables.css?v=<?= e(MP_ASSET_VER) ?>-review7'] as $file => $link) {
    words_check(str_contains($src('public/' . $file), $link), "$file fetches the changed stylesheet under a new version");
}

echo "Fleet plain words: $count checks passed\n";
