<?php
/**
 * Milepost — one row of tabs for screens that belong together (mp_tabs() and mp_tab_family() in
 * lib/render.php). CLI only. HERMETIC and DB-FREE.
 *
 *   php portal/tests/page_tabs_test.php
 *
 * A. mp_tabs() prints every tab as a link, marks this page's tab once, escapes what it is given, leaves
 *    out an address that is not a relative path, and prints nothing for a row of fewer than two tabs.
 * B. mp_tab_family() offers each reader the tabs the rail would: Script runs, Approvals, Compliance
 *    packs and Policies to administrators, Protection and Westy to administrators and technicians, Platform
 *    operations to the house's administrators; Westy's Alert queue only while a queue is open to the
 *    reader, and Compliance packs only while that feature is on. Every address is a real page. A client's
 *    own pages (D7) are offered per role exactly as their links were, and each keeps its own check.
 * C. Every page a group lists draws that group's row, marked as itself, and so do the Fix library's own
 *    pages. A page that is still to get its row is named in $pending until it does.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

const MP_SINGLE_TENANT_ID = 1;
$portal = dirname(__DIR__);
require_once $portal . '/lib/settings_access.php';
require_once $portal . '/lib/bitdefender_workspace.php';   // MP_BD_WORKSPACE_TABS and mp_bd_workspace_url(), for B11
require_once __DIR__ . '/page_head_standin.php';
function e($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
eval(tabs_source());

/* ── A. The row. ───────────────────────────────────────────────────────────────────────────────── */
$row = mp_tabs('Health board', [['Now', 'noc.php'], ['Unusual behaviour', 'baselines.php']], 'baselines.php');
t('A1: one nav named for the group, a link per tab, this page marked once',
    $row === '<nav class="seg mp-tabs" aria-label="Health board"><a class="seg-btn" href="noc.php">Now</a>'
        . '<a class="seg-btn is-on" href="baselines.php" aria-current="page">Unusual behaviour</a></nav>');
$keyed = mp_tabs('Scripts and fixes', [['Runs by itself', 'automation.php', 16, 'runs'], ['Fix library', 'automation.php?tab=library', 5, 'library'],
    ['Script assistant', 'automation_assistant.php']], 'runs', 'fx-tabs');
t('A2: a part of this page carries its key and is marked by it; a count follows its label quietly',
    str_contains($keyed, '<nav class="seg mp-tabs fx-tabs" aria-label="Scripts and fixes">')
    && str_contains($keyed, '<a class="seg-btn is-on" href="automation.php" data-tab="runs" aria-current="page">Runs by itself <small>16</small></a>')
    && str_contains($keyed, '<a class="seg-btn" href="automation.php?tab=library" data-tab="library">Fix library <small>5</small></a>')
    && str_contains($keyed, '<a class="seg-btn" href="automation_assistant.php">Script assistant</a>')
    && substr_count($keyed, 'aria-current') === 1);
t('A3: a keyed tab is not marked by its address alone', !str_contains(mp_tabs('x', [['A', 'automation.php', null, 'runs'], ['B', 'b.php']], 'automation.php'), 'is-on'));
t('A4: the page\'s own address marks an unkeyed tab, query string included',
    str_contains(mp_tabs('Policies', [['Groups', 'policies.php?tab=groups'], ['Rule sets', 'policies.php?tab=policies']], 'policies.php?tab=policies'),
        '<a class="seg-btn is-on" href="policies.php?tab=policies" aria-current="page">Rule sets</a>'));
$escaped = mp_tabs('A "group" & <more>', [['<b>One</b> & two', 'a.php?x=1&y=2'], ['Two', 'b.php', 3]], 'none');
t('A5: labels, the group name and addresses are escaped; nothing given is printed as markup',
    str_contains($escaped, 'aria-label="A &quot;group&quot; &amp; &lt;more&gt;"') && str_contains($escaped, '&lt;b&gt;One&lt;/b&gt; &amp; two')
    && str_contains($escaped, 'href="a.php?x=1&amp;y=2"') && !str_contains($escaped, '<b>') && !str_contains($escaped, 'is-on'));
foreach (['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'https://elsewhere.example', '//elsewhere.example/x', '/root.php', "a\\b.php", 'a b.php', "a\tb.php", "a\x7Fb.php", ''] as $i => $bad) {
    t("A6.$i: an address that is not a relative path on this site is left out (" . json_encode($bad) . ')',
        mp_tabs('x', [['Bad', $bad], ['Good', 'good.php'], ['Also good', 'also.php']], 'good.php') === mp_tabs('x', [['Good', 'good.php'], ['Also good', 'also.php']], 'good.php'));
}
t('A7: fewer than two tabs is no row', mp_tabs('x', [['Only', 'only.php']], 'only.php') === '' && mp_tabs('x', [], '') === ''
    && mp_tabs('x', [['Only', 'only.php'], ['Bad', 'javascript:x']], 'only.php') === '');
t('A8: a count that is not a whole number is not shown; a tab with no label or address is left out',
    !str_contains(mp_tabs('x', [['A', 'a.php', '7'], ['B', 'b.php', 2.5]], ''), '<small>')
    && mp_tabs('x', [['', 'a.php'], ['B', ''], 'not a tab', ['C', 'c.php'], ['D', 'd.php']], '') === mp_tabs('x', [['C', 'c.php'], ['D', 'd.php']], ''));
t('A9: the extra class keeps only letters, digits, - and _', str_contains(mp_tabs('x', [['A', 'a.php'], ['B', 'b.php']], '', 'fx-tabs" onclick="x'), 'class="seg mp-tabs fx-tabs onclickx"'));

/* ── B. Who is offered which tabs. ────────────────────────────────────────────────────────────── */
$house = ['role' => 'admin', 'tenant_id' => 1];
$admin = ['role' => 'admin', 'tenant_id' => 2];
$tech = ['role' => 'tech', 'tenant_id' => 2];
$viewer = ['role' => 'viewer', 'tenant_id' => 2];
$hrefs = static fn(array $tabs): array => array_map(static fn(array $tab): string => $tab[1], $tabs);
$scriptsBase = ['automation.php', 'automation.php?tab=library', 'automation.php?tab=activity', 'automation.php?tab=safety', 'automation_assistant.php'];
t('B1: Scripts and fixes: its four parts for everyone who can open it, and Script assistant for the staff it lets in',
    $hrefs(mp_tab_family('scripts', $tech)) === $scriptsBase && $hrefs(mp_tab_family('scripts', $viewer)) === array_slice($scriptsBase, 0, 4));
t('B2: Approvals is offered to administrators only, last',
    $hrefs(mp_tab_family('scripts', $admin)) === [...$scriptsBase, 'script_runs.php', 'automation_approvals.php']
    && $hrefs(mp_tab_family('scripts', $house)) === [...$scriptsBase, 'script_runs.php', 'automation_approvals.php']);
$counted = mp_tab_family('scripts', $tech, ['runs' => 4, 'library' => 9, 'automation_assistant.php' => 2, 'activity' => 'many']);
t('B3: a count is added by key or address, and only a whole number', $counted[0][2] === 4 && $counted[1][2] === 9 && $counted[4][2] === 2
    && ($counted[2][2] ?? null) === null && ($counted[0][3] ?? '') === 'runs' && !isset($counted[4][3]));
t('B4: Health board: now and unusual behaviour, for everyone', $hrefs(mp_tab_family('health', $viewer)) === ['noc.php', 'baselines.php']);
t('B5: Policies is administrators\' only; anyone else gets no row',
    $hrefs(mp_tab_family('policies', $admin)) === ['policies.php?tab=groups', 'policies.php?tab=policies', 'policies.php?tab=assignments', 'policy_preview.php']
    && mp_tab_family('policies', $tech) === [] && mp_tabs('Policies', mp_tab_family('policies', $tech), 'policy_preview.php') === '');
t('B6: Platform operations is the house\'s administrators\' only, as the rail and the pages have it',
    $hrefs(mp_tab_family('platform', $house)) === ['tenants.php', 'email_test.php'] && mp_tab_family('platform', $admin) === []
    && mp_tab_family('platform', ['role' => 'tech', 'tenant_id' => 1]) === []);
t('B7: an unknown group is no tabs', mp_tab_family('nonsense', $house) === []);
$queue = 'q-7f3a/b c';   // an id needing escape, to show the address is built safely
t('B9: Westy: overview and troubleshooting for administrators and technicians, the alert queue only while one is open to them',
    $hrefs(mp_tab_family('westy', $tech)) === ['westy.php', 'westy_diag.php'] && $hrefs(mp_tab_family('westy', $admin, [], ['queue' => null])) === ['westy.php', 'westy_diag.php']
    && $hrefs(mp_tab_family('westy', $tech, [], ['queue' => ''])) === ['westy.php', 'westy_diag.php']
    && $hrefs(mp_tab_family('westy', $tech, [], ['queue' => $queue])) === ['westy.php', 'westy_diag.php', 'westy_queue.php?id=q-7f3a%2Fb%20c']
    && mp_tab_family('westy', $viewer, [], ['queue' => $queue]) === []);
t('B10: Reports: client reports for everyone; compliance packs for administrators while that feature is on',
    $hrefs(mp_tab_family('reports', $tech, [], ['compliance' => true])) === ['reports.php'] && $hrefs(mp_tab_family('reports', $admin)) === ['reports.php']
    && $hrefs(mp_tab_family('reports', $admin, [], ['compliance' => 1])) === ['reports.php']
    && $hrefs(mp_tab_family('reports', $admin, [], ['compliance' => true])) === ['reports.php', 'reports.php?view=compliance']
    && mp_tabs('Reports', mp_tab_family('reports', $tech), 'reports.php') === '');
$parts = array_slice(mp_tab_family('protection', $tech, [], ['client' => 21, 'threats' => true, 'detections' => true]), 0, 7);
t('B11: Protection: its parts are MP_BD_WORKSPACE_TABS, by key, at the addresses bitdefender.php gives them, for one client or all',
    array_map(static fn(array $t): string => (string)$t[3], $parts) === array_keys(MP_BD_WORKSPACE_TABS)
    && array_map(static fn(array $t): string => $t[0], $parts) === array_values(MP_BD_WORKSPACE_TABS)
    && $hrefs($parts) === array_map(static fn(string $k): string => mp_bd_workspace_url($k, 21), array_keys(MP_BD_WORKSPACE_TABS))
    && $hrefs(array_slice(mp_tab_family('protection', $admin, [], ['threats' => true, 'detections' => true]), 0, 7)) === array_map(static fn(string $k): string => mp_bd_workspace_url($k), array_keys(MP_BD_WORKSPACE_TABS))
    && $hrefs(array_slice(mp_tab_family('protection', $admin, [], ['client' => -3, 'threats' => true, 'detections' => true]), 0, 7)) === array_map(static fn(string $k): string => mp_bd_workspace_url($k), array_keys(MP_BD_WORKSPACE_TABS)));
t('B11: Threats and Detections are parts only while they are read from Bitdefender',
    array_column(mp_tab_family('protection', $tech, [], ['threats' => 1, 'detections' => 1]), 3) === array_values(array_diff(array_keys(MP_BD_WORKSPACE_TABS), ['threats', 'detections'])));
t('B12: Protection ends with its detailed reports, and only administrators and technicians are offered it',
    array_slice(mp_tab_family('protection', $tech), 5) === [['Detailed reports', 'security.php']] && mp_tab_family('protection', $viewer) === []);
t('B12: with a name on record they are named for whose Bitdefender account they cover',
    array_slice(mp_tab_family('protection', $tech, [], ['provider' => 'Lakeside IT']), 5) === [["Lakeside IT's own account", 'security.php']]
    && str_contains(mp_tabs('Protection sections', mp_tab_family('protection', $tech, [], ['provider' => 'A & <b>B</b>']), 'security.php'), '>A &amp; &lt;b&gt;B&lt;/b&gt;&#039;s own account</a>')
    && array_slice(mp_tab_family('protection', $tech, [], ['provider' => ['x']]), 5) === [['Detailed reports', 'security.php']]);
t('B13: Updates: its three parts, by key, for everyone who can open it',
    array_map(static fn(array $t): array => [$t[0], $t[1], $t[3]], mp_tab_family('updates', $viewer)) === [['Status', 'patches.php', 'status'],
        ['Update plans', 'patches.php?tab=plans', 'plans'], ['Update rules', 'patches.php?tab=rules', 'rules']]
    && mp_tab_family('updates', $tech) === mp_tab_family('updates', $admin));
// The client's own pages (D7). Each reader is offered exactly the pages its links were offered before:
// the client's people and network monitoring were an administrator's, Protection was on every staff
// reader's client page, and the compliance pack is an administrator's while that feature is on.
$clientTabs = static fn(array $u, array $context): array => array_map(static fn(array $t): array => [$t[0], $t[1]], mp_tab_family('client', $u, [], $context));
$forEveryone = [['Computers', 'client.php?id=7'], ['Alerts', 'alerts.php?client=7'], ['Updates', 'patches.php?client=7']];
$network = [['Network', 'network_integrations.php?id=7']];
$protection = [['Protection', 'bitdefender.php?tab=computers&client_id=7']];
$autonomy = [['Autonomy', 'client_autonomy.php?id=7']];
$monitoring = [['Monitoring settings', 'customer_monitoring.php?id=7']];
$report = [['Report', 'client_report.php?id=7']];
$compliancePack = [['Compliance pack', 'compliance_pack.php?id=7']];
t('B14: a client\'s administrator is offered every page of the client, the compliance pack only while that feature is on',
    $clientTabs($admin, ['client' => 7, 'compliance' => true]) === [...$forEveryone, ...$network, ...$protection, ...$autonomy, ...$monitoring, ...$report, ...$compliancePack]
    && $clientTabs($admin, ['client' => 7]) === [...$forEveryone, ...$network, ...$protection, ...$autonomy, ...$monitoring, ...$report]
    && $clientTabs($admin, ['client' => 7, 'compliance' => 1]) === $clientTabs($admin, ['client' => 7])
    && $clientTabs($house, ['client' => 7, 'compliance' => true]) === $clientTabs($admin, ['client' => 7, 'compliance' => true]));
t('B15: a technician is offered the client\'s computers, alerts, updates, Protection, Autonomy and report: no network monitoring, monitoring settings or compliance pack',
    $clientTabs($tech, ['client' => 7, 'compliance' => true]) === [...$forEveryone, ...$protection, ...$autonomy, ...$report]
    && $clientTabs($tech, ['client' => 7]) === $clientTabs($tech, ['client' => 7, 'compliance' => true]));
t('B16: any other reader (the app has no read-only role today) is offered only the pages that let every signed-in person in',
    $clientTabs($viewer, ['client' => 7, 'compliance' => true]) === [...$forEveryone, ...$report] && $clientTabs([], ['client' => 7]) === [...$forEveryone, ...$report]);
t('B17: no client is no tabs, and the client is a whole number above zero',
    mp_tab_family('client', $admin) === [] && mp_tab_family('client', $admin, [], ['client' => 0]) === []
    && mp_tab_family('client', $admin, [], ['client' => -7]) === [] && mp_tab_family('client', $admin, [], ['client' => '7']) === []
    && mp_tabs('Client', mp_tab_family('client', $admin, [], ['client' => 0]), 'client.php?id=0') === '');
// A tab offered to everyone is a page that lets every signed-in person in; a tab offered to fewer is a page
// that turns everyone else away on the server. The row decides no access: if a page's own check changes,
// this says so, and who is offered its tab must change with it.
$gate = [
    'client.php' => '$user = require_login($returnTo);',
    'alerts.php' => '$user = require_login();',
    'patches.php' => '$user = require_login();',
    'client_report.php' => '$user = require_login();',
    'network_integrations.php' => '$user=require_admin($returnTo);',
    'customer_monitoring.php' => '$user = require_admin();',
    'compliance_pack.php' => '$user = require_admin();',
    'bitdefender.php' => "if (!in_array((string)(\$user['role'] ?? ''), ['admin', 'tech'], true)) {",
    'client_autonomy.php' => "if(!in_array(\$user['role']??null,['admin','tech'],true))",
];
$gated = [];
foreach (mp_tab_family('client', $house, [], ['client' => 7, 'compliance' => true]) as $tab) {
    $file = explode('?', $tab[1], 2)[0];
    $source = str_replace("\r\n", "\n", (string)@file_get_contents($portal . '/public/' . $file));
    if (!isset($gate[$file]) || !str_contains($source, $gate[$file])) $gated[] = $file;
}
t('B18: each client tab\'s page keeps the check its readers were chosen by (' . implode(', ', $gated) . ')', $gated === [] && count($gate) === 9);
t('B19: the compliance pack is offered while that feature is on, as compliance_pack.php itself decides',
    str_contains(str_replace("\r\n", "\n", (string)file_get_contents($portal . '/public/compliance_pack.php')), "if (!(cfg('compliance', [])['enabled'] ?? false)) {")
    && str_contains(str_replace("\r\n", "\n", (string)file_get_contents($portal . '/lib/client_dashboard.php')),
        "return mp_tab_family('client', \$user, [], ['client' => \$clientId, 'compliance' => !empty(cfg('compliance', [])['enabled'])]);"));
$every = ['westy' => ['queue' => $queue], 'reports' => ['compliance' => true], 'client' => ['client' => 7, 'compliance' => true]];   // the context that shows each group's every tab
$groups = ['scripts', 'health', 'policies', 'platform', 'westy', 'reports', 'protection', 'updates', 'client'];
$missing = [];
foreach ($groups as $group) {
    foreach (mp_tab_family($group, $house, [], $every[$group] ?? []) as $tab) {
        $file = explode('?', $tab[1], 2)[0];
        if (!is_file($portal . '/public/' . $file)) $missing[] = $tab[1];
    }
}
t('B8: every tab is a page that exists (' . implode(', ', $missing) . ')', $missing === []);

/* ── C. Every page of a group draws the group's row, marked as itself. ───────────────────────── */
$read = static fn(string $file): string => str_replace("\r\n", "\n", (string)file_get_contents($portal . '/' . (str_contains($file, '/') ? $file : 'public/' . $file)));
$drawnIn = [   // a page whose row its view draws
    'bitdefender.php' => 'lib/bitdefender_workspace_view.php',
    'client.php' => 'lib/client_dashboard.php',
    'script_runs.php' => 'lib/script_run_web.php',
];
$draws = [
    'automation.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), \$tab, 'fx-tabs')",
    'automation_assistant.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'automation_assistant.php')",
    'automation_approvals.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'automation_approvals.php')",
    'script_runs.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'script_runs.php')",
    'noc.php' => "mp_tabs('Health board', mp_tab_family('health', \$user), 'noc.php')",
    'baselines.php' => "mp_tabs('Health board', mp_tab_family('health', \$user), 'baselines.php')",
    'policies.php' => "mp_tabs('Policies', mp_tab_family('policies', \$user), 'policies.php?tab=' . \$tab)",
    'policy_preview.php' => "mp_tabs('Policies', mp_tab_family('policies', \$user), 'policy_preview.php')",
    'tenants.php' => "mp_tabs('Platform operations', mp_tab_family('platform', \$user), 'tenants.php')",
    'email_test.php' => "mp_tabs('Platform operations', mp_tab_family('platform', \$user), 'email_test.php')",
    'westy.php' => "mp_tabs('Westy', mp_tab_family('westy', \$user, [], ['queue' => \$queueOpen]), 'westy.php')",
    'westy_diag.php' => "mp_tabs('Westy', mp_tab_family('westy', \$user, [], ['queue' => \$queueOpen]), 'westy_diag.php')",
    'westy_queue.php' => "mp_tabs('Westy', mp_tab_family('westy', \$user, [], ['queue' => (string)\$queue['id']]), 'westy_queue.php?id=' . rawurlencode((string)\$queue['id']))",
    'reports.php' => "mp_tabs('Reports', mp_tab_family('reports', \$user, [], ['compliance' => \$compliance]), \$view === 'compliance' ? 'reports.php?view=compliance' : 'reports.php')",
    'bitdefender.php' => "mp_tabs('Protection sections', mp_tab_family('protection', (array)(\$m['user'] ?? []), [], ['client' => (int)\$clientId, 'provider' => \$m['provider'] ?? '', 'threats' => \$m['threats'] ?? false, 'detections' => \$m['detections'] ?? false]), \$tab)",
    'security.php' => "mp_tabs('Protection sections', mp_tab_family('protection', \$user, [], ['provider' => \$providerName, 'threats' => mp_bd_incidents_config(\$tenantSlug, \$rawConfig) !== null, 'detections' => mp_bd_events_config(\$tenantSlug, \$rawConfig) !== null]), 'security.php')",
    'patches.php' => "mp_tabs('Updates', mp_tab_family('updates', \$user), \$tab)",
    // the Fix library's own pages, under Scripts and fixes' Fix library
    'script_catalog.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'library')",
    'script_library.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'library')",
    // the safety checks' own pages, under Scripts and fixes' Safety checks
    'automation_review.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'safety')",
    'automation_closeout.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'safety')",
    'script_audit.php' => "mp_tabs('Scripts and fixes', mp_tab_family('scripts', \$user), 'safety')",
    // one client's pages, named for the client: its own page draws the row under its head (the route hands
    // the view the tabs it may offer), and each other page is led by the crumb and the row (client_dashboard_lead())
    'client.php' => "mp_tabs(\$clientName !== '' ? \$clientName : 'Client', \$tabs, 'client.php?id=' . (int)(\$client['id'] ?? 0))",
    'customer_monitoring.php' => "client_dashboard_lead(\$user, \$client, 'customer_monitoring.php?id=' . \$clientId)",
    'client_autonomy.php' => "client_dashboard_lead(\$user, \$client, 'client_autonomy.php?id=' . \$clientId)",
    'client_report.php' => "client_dashboard_lead(\$user, \$client, 'client_report.php?id=' . (int)\$clientId)",
    'compliance_pack.php' => "client_dashboard_lead(\$user, \$client, 'compliance_pack.php?id=' . (int)\$clientId)",
    'network_integrations.php' => "\$data['client_lead']=client_dashboard_lead(\$user,\$client,'network_integrations.php?id='.\$clientId);",
];
// A client's Alerts and Updates are the cross-client lists opened on that client by the client filter
// (lib/client_filter.php): they keep their own rows, and the client stays chosen as the reader moves on.
$elsewhere = ['alerts.php' => 'mp_client_filter()', 'patches.php' => 'mp_client_filter()'];
foreach ($draws as $file => $call) {
    t("C1: $file draws its group's row, marked as itself", substr_count($read($drawnIn[$file] ?? $file), $call) === 1);
}
// These pages select the same Script runs tab through their shared head. Checking
// the actual loader and call keeps the view mapping above from hiding a disconnected page.
foreach (['script_runs.php', 'script_run_new.php', 'script_run.php', 'script_run_output.php'] as $file) {
    $page = $read($file);
    $loader = "require_once __DIR__ . '/../lib/script_run_web.php';";
    $readerAt = strpos($page, 'script_run_web_user()');
    $headAt = strpos($page, 'script_run_web_head(');
    t("C1: $file loads and calls the shared Script runs head after its reader check",
        substr_count($page, $loader) === 1 && substr_count($page, 'script_run_web_head(') === 1
        && $readerAt !== false && $headAt !== false && strpos($page, $loader) < $readerAt && $readerAt < $headAt);
}
t('C1: policy_preview.php shows Policies\' row on the picker and on one computer\'s rules alike', substr_count($read('policy_preview.php'), '<?= $policyTabs ?>') === 2);
t('C1: Westy\'s pages ask for the queue the reader may open, and bitdefender.php hands its reader to the view',
    str_contains($read('westy.php'), '$queueOpen = mp_westy_hub_queue_open($pdo,$user);') && str_contains($read('westy_diag.php'), '$queueOpen = westy_queue_open_for($pdo, $user);')
    && str_contains($read('bitdefender.php'), "\$model = compact('user', "));
t('C1: client.php hands its view the tabs this reader may be offered', str_contains($read('client.php'), 'client_dashboard_tab_family($user, $clientId), $adminLinks);'));
$pending = [];   // [file => why]: a page a group lists that does not draw the row yet
$unlisted = [];
foreach ($groups as $group) {
    foreach (mp_tab_family($group, $house, [], $every[$group] ?? []) as $tab) {
        $file = explode('?', $tab[1], 2)[0];
        if (!isset($draws[$file]) && !isset($pending[$file]) && !($group === 'client' && isset($elsewhere[$file]))) $unlisted[] = $file;
    }
}
t('C2: every page a group lists draws the row or is named as next (' . implode(', ', array_unique($unlisted)) . ')', $unlisted === []);
foreach ($pending as $file => $why) {
    t("C3: $file does not draw the row yet ($why); take it out of \$pending when it does",
        !str_contains($read($file), 'mp_tab_family(') && !str_contains($read($file), 'client_dashboard_tab_family('));
}
foreach ($elsewhere as $file => $filter) {
    t("C3: a client's tab to $file opens it on that client, which it reads from the address", str_contains($read($file), $filter));
}
t('C4: the client page\'s old Monitoring button and More menu are gone, page and stylesheet',
    !str_contains($read('lib/client_dashboard.php'), 'client-more') && !str_contains($read('public/assets/css/client.css'), 'client-more')
    && !str_contains($read('lib/client_dashboard.php'), '>Monitoring</a>') && !str_contains($read('client.php'), "\$adminLinks['monitoring']"));
t('C4: the report and the compliance pack link to the client and its report by the row and the crumb, not by their own buttons',
    !str_contains($read('client_report.php'), '>Open client</a>') && !str_contains($read('compliance_pack.php'), '>Open client</a>')
    && !str_contains($read('compliance_pack.php'), '>Client report</a>'));
$lead = static fn(string $file, string $id): string => "<?= client_dashboard_lead(\$user, \$client, '$file?id=' . $id) ?>\n";
t('C6: the crumb and the client\'s row lead each other page of the client, before the page\'s own head',
    str_contains($read('customer_monitoring.php'), $lead('customer_monitoring.php', '$clientId') . "<?php /* Named as its tab in the client's row is; the client's name leads the page in the crumb above. */\n      mp_page_head('Monitoring settings', [")
    && str_contains($read('client_report.php'), $lead('client_report.php', '(int)$clientId') . '<div class="cr-page">')
    && str_contains($read('compliance_pack.php'), $lead('compliance_pack.php', '(int)$clientId') . "<?php mp_page_head((string)\$client['name'] . ' — Compliance evidence pack', ["));
// The client's network pages and its Protection: the client's row leads, above the page's own head and its
// own row (Network sources, Protection sections), with Network or Protection marked.
$networkTab = 'network_integrations.php?id=';
t('C7: every network page of the client is led by the client\'s row with Network marked, above the network head and its sources',
    str_contains($read('lib/snmp_client_presentation.php'), "'monitored', true, is_string(\$data['client_lead'] ?? null) ? \$data['client_lead'] : '');")
    && str_contains($read('unifi_network.php'), "client_dashboard_lead(\$user, \$client, '$networkTab' . \$clientId));")
    && str_contains($read('lib/unifi_view.php'), "render_network_navigation(\$client, 'unifi', true, \$lead);")
    && str_contains($read('network_device_scan.php'), "render_network_navigation(\$client,'device_scan',true,client_dashboard_lead(\$user,\$client,'$networkTab'.\$clientId));")
    && str_contains($read('network_inventory.php'), "render_network_inventory_page(\$client, \$list, \$request['seen'], client_dashboard_lead(\$user, \$client, '$networkTab' . \$clientId), \$failed);")
    && str_contains($read('lib/network_inventory_view.php'), "render_network_navigation(\$client, 'inventory', true, \$lead);")
    && str_contains($read('lib/network_navigation.php'), "<?= \$lead ?>\n    <?php\n    mp_page_head('Network: ' . (string)\$client['name'], ['class' => 'network-source-head',")
    && strpos($read('lib/network_navigation.php'), "mp_page_head('Network: '") < strpos($read('lib/network_navigation.php'), '<nav class="network-source-tabs" aria-label="Network sources">')
    && !str_contains($read('lib/network_navigation.php'), '<h2>')
    && $clientTabs($admin, ['client' => 7])[3] === ['Network', $networkTab . '7']);
t('C7: one client\'s Network list is led by the client\'s row for a reader whose row has Network; the lead itself leaves out everyone else',
    str_contains($read('network.php'), "client_dashboard_lead(\$user, \$networkClient, '$networkTab' . (int)\$networkClient['id']);")
    && str_contains($read('network.php'), "render_network_navigation(\$networkClient, 'scan', \$isAdmin, \$networkLead);")
    && str_contains($read('lib/client_dashboard.php'), "if (!in_array(\$current, array_map(static fn(array \$tab): string => (string)\$tab[1], \$tabs), true)) return '';"));
$protectionTab = array_values(array_filter(mp_tab_family('client', $tech, [], ['client' => 21]), static fn(array $t): bool => $t[0] === 'Protection'))[0][1] ?? '';
t('C8: one client\'s Protection is led by the client\'s row with Protection marked, above Protection\'s own head and row; all clients\' has none',
    str_contains($read('bitdefender.php'), "\$clientLead = \$clientId > 0 && \$client !== null ? client_dashboard_lead(\$user, \$client, mp_bd_workspace_url('computers', \$clientId)) : '';")
    && str_contains($read('bitdefender.php'), "\$model = compact('user', 'clientLead', ")
    && str_contains($read('lib/bitdefender_workspace_view.php'), "<?= is_string(\$m['clientLead'] ?? null) ? \$m['clientLead'] : '' ?>\n  <div class=\"bd-heading\">")
    && $protectionTab === mp_bd_workspace_url('computers', 21));
t('C6: the lead is for the screen, never a printed report or pack',
    str_contains($read('lib/client_dashboard.php'), "return '<div class=\"client-lead no-print\">'")
    && str_contains($read('client_report.php'), '.topbar, .foot, .no-print { display: none !important; }')
    && str_contains($read('compliance_pack.php'), '.topbar, .foot, .no-print { display: none !important; }'));
t('C4: Scripts and fixes\' old hand-built row is gone', !str_contains($read('automation.php'), 'role="navigation" aria-label="Scripts and fixes"')
    && !str_contains($read('policies.php'), 'role="tablist"'));
$css = $read('public/assets/css/app.css'); $js = $read('public/assets/js/app.js');
$phone = substr($css, (int)strpos($css, '@media(max-width:780px){' . "\n" . '  .seg.mp-tabs{'));
t('C5: on a phone a row keeps one line and scrolls sideways, with an edge shade only while there is more, and the current tab is scrolled into view',
    str_starts_with($phone, "@media(max-width:780px){\n  .seg.mp-tabs{flex-wrap:nowrap;overflow-x:auto;")
    && substr_count(substr($phone, 0, (int)strpos($phone, "\n}\n")), ' no-repeat local') === 2 && substr_count(substr($phone, 0, (int)strpos($phone, "\n}\n")), ' no-repeat scroll') === 2
    && str_contains($js, "row.scrollLeft += (tab.left - box.left) - (box.width - tab.width) / 2;")
    && !str_contains(substr($js, (int)strpos($js, '/* A row of tabs (mp_tabs()'), 900), 'scrollIntoView'));
t('C4: Protection\'s old hand-built row is gone, page and stylesheet', !str_contains($read('lib/bitdefender_workspace_view.php'), 'bd-tabs')
    && !str_contains($read('public/assets/css/bitdefender.css'), 'bd-tabs'));

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
