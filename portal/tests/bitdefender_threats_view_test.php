<?php
/** The Threats tab and the page of one threat as they are drawn: what is known, what is not, and text an attacker wrote. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_threats.php';
require_once __DIR__ . '/../lib/bitdefender_threat_actions.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
$passed = 0;
function tv_check(bool $ok, string $what): void
{
    global $passed;
    if (!$ok) { fwrite(STDERR, "FAIL: $what\n"); exit(1); }
    $passed++;
}
$now = gmmktime(14, 31, 0, 12, 22, 2026);
$hostile = '"><img src=x onerror=alert(1)> \' https://bad.example.invalid/?a=1&b=2';
$safe = e($hostile);

/* ── The address ── */
tv_check(mp_bd_threats_query([]) === ['state' => '', 'q' => '', 'page' => 1], 'the open ones first');
tv_check(mp_bd_threats_query(['state' => 'all', 'q' => ' pc ', 'page' => '3']) === ['state' => 'all', 'q' => 'pc', 'page' => 3], 'a filter, a search and a page');
foreach ([['state' => 'look'], ['state' => ['all']], ['q' => ['x']], ['q' => "\xff"], ['page' => '0'], ['page' => 'x']] as $bad) tv_check(mp_bd_threats_query($bad) === null, 'an address that is not ours');
$one = ['tab' => 'threats', 'client_id' => '21'];
tv_check(mp_bd_workspace_query($one + ['state' => 'all', 'q' => 'a', 'page' => '2', 'agent_id' => '5', 'fragment' => 'threats']) === ['tab' => 'threats', 'client_id' => 21, 'agent_id' => 5, 'fragment' => 'threats'], 'the tab, one computer\'s threats and the results alone');
tv_check(mp_bd_workspace_query(['tab' => 'threats', 'agent_id' => '5']) === null && mp_bd_workspace_query($one + ['incident' => 'x']) === null, 'a computer needs its client');
tv_check(mp_bd_threats_url(21) === 'bitdefender.php?tab=threats&client_id=21'
    && mp_bd_threats_url(21, ['state' => 'all', 'q' => 'a b', 'page' => 2], 5, true) === 'bitdefender.php?tab=threats&client_id=21&agent_id=5&state=all&q=a+b&page=2&fragment=threats', 'the addresses the tab uses');

/* ── The list ── */
$row = static fn(array $incident, ?array $agent = null, int $client = 21): array => ['incident' => $incident, 'client_id' => $client, 'client' => 'Dune & Co', 'agent' => $agent];
$linked = ['id' => 5, 'client_id' => 21, 'hostname' => 'PC-5', 'display_name' => 'Front <desk>'];
$list = ['rows' => [$row(bd_test_incident(123, ['score' => 88, 'action' => 'partially_blocked', 'status' => 'in_progress']), $linked),
        $row(bd_test_incident(124, ['name' => $hostile, 'attack_types' => ["Type <i>$hostile"], 'score' => 51, 'computer' => ['endpoint_ref' => 'ep_' . str_repeat('a', 32), 'name' => $hostile]])),
        $row(bd_test_extended(125, ['name' => '', 'attack_types' => [], 'score' => null]))],
    'counts' => ['open' => 3, 'all' => 9], 'matches' => 3, 'page' => 1, 'pages' => 1, 'answered' => 1, 'total' => 1, 'covered' => 1, 'oldest' => $now - 360, 'newest' => $now - 360, 'expired' => null,
    'late' => 0, 'failed' => [], 'unknown' => ['not_connected' => [], 'refused' => [], 'unread' => [], 'expired' => []], 'cut' => [], 'more' => false, 'agent' => null, 'placed' => true, 'since' => null, 'matched_at' => null, 'refused_at' => null];
$names = [21 => 'Dune & Co', 22 => 'Harbor <b>', 23 => 'Alder', 24 => 'Bay', 25 => 'Cove', 26 => 'Dock', 27 => 'Echo'];
$draw = static function (array $change = [], array $view = [], int $client = 21, bool $detections = false) use ($list, $names, $now): string {
    ob_start();
    mp_bd_threats_render_results($change + $list, $view + ['state' => '', 'q' => '', 'page' => 1], $client, $names, $now, $detections);
    return (string)ob_get_clean();
};
$html = $draw();
tv_check(substr_count($html, 'data-bd-threat-row') === 3 && str_contains($html, 'Checked 6 minutes ago ('), 'every threat with the age of the answer');
tv_check(str_contains($draw(detections: true), 'Single files and web pages are under <a href="bitdefender.php?tab=detections&amp;client_id=21#bd-saved-title">Detections</a>.') && !str_contains($html, 'tab=detections'), 'where the detections are, only when there is such a tab');
tv_check(str_contains($html, '<span class="tag tag-sev-critical">High</span><small>Score 88 of 100</small>') && str_contains($html, '<span class="tag tag-sev-warning">Medium</span>') && str_contains($html, '<span class="tag">Not rated</span>'), 'how bad in words and as a number');
tv_check(str_contains($html, 'href="bitdefender_threat.php?client_id=21&amp;incident=' . bd_test_incident_ref(123) . '">Sample.<wbr>Detection.<wbr>123</a>') && str_contains($html, 'Incident 123'), 'what it was, with a link to it: a long name breaks after a dot');
tv_check(str_contains($html, 'href="agent.php?id=5">Front &lt;desk&gt;</a>') && substr_count($html, '<small>No matching computer known in Milepost</small>') === 1, 'a computer Milepost knows is a link, of another one it says that it knows no match');
tv_check(str_contains($html, '>Suspicious activity</a>') && str_contains($html, '3 computers'), 'one that has no name and touched several computers');
$unnamed = $draw(['rows' => [$row(bd_test_incident(126, ['computer' => null]))]]);
tv_check(str_contains($unnamed, '>Bitdefender does not name the computer</td>') && !str_contains($unnamed, 'agent.php'), 'one whose computer Bitdefender does not name');
tv_check(str_contains($html, 'Partly blocked') && str_contains($html, '<span class="tag tag-st-acked">In progress</span>') && str_contains($html, 'Dec 21, 2026 09:30&nbsp;UTC'), 'what was done, where it stands and the last change');
tv_check(array_map('mp_bd_threat_status_tag', MP_BD_INCIDENT_STATUSES) === ['<span class="tag tag-st-open">Open</span>', '<span class="tag tag-st-acked">In progress</span>', '<span class="tag tag-st-resolved">Closed</span>',
    '<span class="tag tag-st-resolved">False alarm</span>', '<span class="tag tag-st-resolved">Closed by Bitdefender</span>', '<span class="tag">Not known</span>'], 'each status in the color of an alert in that state');
tv_check(substr_count($html, $safe) >= 2 && str_contains($html, str_replace('.', '.<wbr>', $safe)) && !str_contains($html, '<img') && !str_contains($html, 'href="https://bad') && !str_contains($html, '<i>'), 'a hostile name is only text');
tv_check(!str_contains($html, 'Dune') && str_contains($draw(client: 0), 'data-label="Client">Dune &amp; Co'), 'the client only where there are several');
tv_check(str_contains($html, 'Open <small>3</small>') && str_contains($html, 'All <small>9</small>'), 'both filters with their counts');
tv_check(preg_match('/customer/i', $html) === 0, 'staff pages say client');

/* ── What is not known is said, and never as "no threats" ── */
$none = ['rows' => [], 'counts' => ['open' => 0, 'all' => 0], 'matches' => 0];
$unknown = static fn(array $which): array => ['unknown' => $which + $list['unknown']];
tv_check(str_contains($draw($none), 'No open threats.'), 'the client answered: there are none');
$silent = $none + ['answered' => 0, 'covered' => 0, 'oldest' => null, 'newest' => null];
foreach (['not_connected' => 'This client is not connected to a Bitdefender company yet.', 'refused' => 'Bitdefender doesn&#039;t let Milepost read this client&#039;s threats.',
    'unread' => 'This client&#039;s threats have not been read yet.'] as $why => $said) {
    $html = $draw($unknown([$why => [21]]) + $silent);
    tv_check(str_contains($html, $said) && !str_contains($html, 'No open threats') && !str_contains($html, 'No threats'), "one client: $why");
}
tv_check(str_contains($draw($unknown(['refused' => [21]]) + ['refused_at' => $now - 60] + $silent), 'Check the plan in GravityZone. Last asked 1 minute ago (14:30 UTC).'), 'and when it was refused last');
$html = $draw($unknown(['expired' => [21]]) + ['expired' => $now - 90000] + $silent);
tv_check(str_contains($html, 'That is too long ago to show.') && !str_contains($html, 'No open threats'), 'one client: too old');
$html = $draw($unknown(['not_connected' => [22, 23, 24, 25, 26, 27], 'refused' => [23], 'unread' => [24], 'expired' => [25]]) + $none, client: 0);
tv_check(str_contains($html, 'Not connected to Bitdefender: Alder, Bay, Cove, Dock, Echo and 1 more.') && str_contains($html, 'Bitdefender doesn&#039;t let Milepost read the threats of: Alder.')
    && str_contains($html, 'Not read yet: Bay.') && str_contains($html, 'Read too long ago to show: Cove.'), 'all clients: each reason with its clients');
tv_check(!str_contains($html, 'No open threats.') && str_contains($html, 'No open threats at the clients that could be read.'), 'and the rest is said to be the rest');
tv_check(str_contains($draw($unknown(['unread' => [22]]) + $none, client: 0), 'Not read yet: Harbor &lt;b&gt;.'), 'client names are escaped');
tv_check(str_contains($draw(['cut' => [21 => [412, 300]]]), 'Bitdefender has 412 open threats. The 300 that changed last are here.')
    && str_contains($draw(['cut' => [21 => [412, 300]]], client: 0), 'Dune &amp; Co: Bitdefender has 412 open threats. The 300 that changed last are here.'), 'a list that was cut says so');
tv_check(str_contains($draw(['more' => true], ['state' => 'all']), 'Bitdefender has more closed ones') && !str_contains($draw(['more' => true]), 'more closed ones'), 'so does the list of all');
tv_check(str_contains($draw($none, ['q' => $hostile]), 'No threats match your search.') && str_contains($draw($none, ['q' => $hostile]), 'value="' . $safe . '"'), 'a search without a result');
foreach ([['cut' => [21 => [412, 300]]], ['cut' => [21 => [412, 300]], 'since' => $now - 7200]] as $change) {
    foreach ([['q' => 'pc'], ['q' => 'pc', 'state' => 'all'], []] as $view) {
        $html = $draw($change + $none, $view);
        tv_check(str_contains($html, 'Nothing found among the threats listed here. Bitdefender has more open threats than are listed.') && !str_contains($html, 'No threats') && !str_contains($html, 'No open threats'), 'nothing in a list that was cut is not "none"');
    }
}
tv_check(str_contains($draw(['cut' => [21 => [412, 300]], 'agent' => $linked] + $none), 'Bitdefender has more open threats than are listed.'), 'nor is it for one computer');
$html = $draw(['more' => true] + $none, ['state' => 'all']);
tv_check(str_contains($html, 'Nothing found among the threats listed here.') && !str_contains($html, 'No threats') && !str_contains($html, 'more open threats than'), 'closed ones that are not here');
$html = $draw(['since' => $now - 7200] + $none);
tv_check(str_contains($html, 'No open threats at the last check that worked, 2 hours ago (12:31 UTC).') && !str_contains($html, 'No open threats.'), 'one client that answered with none, but not lately');
tv_check(str_contains($draw(['since' => $now - 7200] + $none, ['state' => 'all']), 'No threats at the last check that worked, 2 hours ago (12:31 UTC).'), 'the same for all of its threats');
$html = $draw(['since' => $now - 7200] + $none, client: 0);
tv_check(str_contains($html, 'No open threats in the lists shown here. Not every list is up to date.') && !str_contains($html, 'No open threats.'), 'all clients, and one of them did not answer lately');
$html = $draw(['since' => $now - 7200] + $none, ['q' => 'pc']);
tv_check(str_contains($html, 'Nothing found among the threats listed here.') && str_contains($html, 'Clear the search') && !str_contains($html, 'No threats match'), 'a search in an older list');

/* ── One computer ── */
$html = $draw(['agent' => $linked, 'placed' => false] + $none);
tv_check(str_contains($html, 'Milepost doesn&#039;t know which Bitdefender record belongs to Front &lt;desk&gt;, so it can&#039;t say which threats are on it.')
    && str_contains($html, '<a href="bitdefender.php?tab=threats&amp;client_id=21#bd-saved-title">Show all threats of this client</a>'), 'a computer whose record is not known');
tv_check(!str_contains($html, 'data-bd-computer-count') && !str_contains($html, '<small>0</small>') && !str_contains($html, 'No open threats') && !str_contains($html, 'bd-computer-tools'), 'gets no list and no zero');
$html = $draw(['agent' => $linked]);
tv_check(str_contains($html, 'Only threats on <strong>Front &lt;desk&gt;</strong>.') && str_contains($html, 'href="bitdefender.php?tab=threats&amp;client_id=21#bd-saved-title">Show all of this client</a>') && str_contains($html, 'agent_id=5&amp;state=all'), 'one computer\'s threats stay that computer\'s');
$html = $draw(['pages' => 3, 'page' => 2, 'matches' => 120], ['page' => 2]);
tv_check(str_contains($html, 'Page 2 of 3') && str_contains($html, 'page=3') && str_contains($html, 'rel="prev"'), 'pages');

/* ── How it unfolded ── */
$nodes = static fn(int ...$n): array => array_map('bd_test_incident_node', $n);
$link = static fn(int $from, int $to): array => ['from' => "n$from", 'to' => "n$to", 'at' => null];
$tree = static fn(array $nodes, array ...$links): array => mp_bd_threat_tree($nodes, $links);
tv_check($tree($nodes(1, 2, 3, 4), $link(2, 1), $link(1, 3), $link(2, 4)) === ['tree' => [[0, 'n2'], [1, 'n1'], [2, 'n3'], [1, 'n4']], 'rest' => []], 'a chain with a branch');
tv_check($tree($nodes(1, 2, 3), $link(1, 3), $link(2, 3)) === ['tree' => [[0, 'n1'], [1, 'n3'], [0, 'n2']], 'rest' => []], 'several parents: shown once');
tv_check($tree([bd_test_incident_node(1), bd_test_incident_node(2, ['trigger' => true]), bd_test_incident_node(3)], $link(1, 2), $link(2, 3), $link(3, 1)) === ['tree' => [[0, 'n2'], [1, 'n3'], [2, 'n1']], 'rest' => []], 'a circle begins where the incident did');
tv_check($tree($nodes(1, 2, 3), $link(1, 2), $link(9, 3), $link(3, 3), $link(2, 8)) === ['tree' => [[0, 'n1'], [1, 'n2']], 'rest' => ['n3']], 'a parent that was cut, and an entry that names itself');
$chain = $tree(array_map('bd_test_incident_node', range(1, 200)), ...array_map(static fn(int $n): array => $link($n, $n + 1), range(1, 199)));
tv_check(count($chain['tree']) === 200 && $chain['tree'][199] === [199, 'n200'], '200 entries in one chain');
tv_check($tree([]) === ['tree' => [], 'rest' => []], 'nothing');

/* ── The page of one threat ── */
$incident = bd_test_incident(123, ['score' => 88, 'part_of' => [bd_test_incident_ref(9)]]);
$binding = ['tenant' => 'tenant-a', 'customer_id' => 'x', 'company_ref' => 'y', 'mapping_revision' => 1];
$model = ['clientId' => 21, 'clientName' => 'Dune & Co', 'ref' => $incident['incident_ref'], 'incident' => $incident, 'checkedAt' => $now - 360, 'agent' => $linked, 'details' => null, 'refusal' => null, 'now' => $now];
$page = static function (array $change = []) use ($model): string {
    ob_start();
    mp_bd_threat_render($change + $model);
    return (string)ob_get_clean();
};
$html = $page();
tv_check(str_contains($html, 'data-bd-panel-src="bitdefender_threat.php?client_id=21&amp;incident=' . $incident['incident_ref'] . '&amp;fragment=1"') && str_contains($html, 'data-bd-panel="bitdefender-threat"')
    && str_contains($html, '<p aria-live="polite" data-bd-checking="Asking Bitdefender how it unfolded…"></p>') && str_contains($html, '<noscript>'), 'it opens before Bitdefender answers');
tv_check(!str_contains(strip_tags($html), 'Asking Bitdefender'), 'and does not say that it asks before its script does');
tv_check(str_contains($html, 'Sample.Detection.123') && str_contains($html, 'From the last check, 6 minutes ago') && str_contains($html, 'This is incident 123 in GravityZone.') && str_contains($html, 'href="agent.php?id=5"'), 'with what the saved list knows');
tv_check(str_contains($page(['incident' => null, 'agent' => null]), 'data-bd-panel-src'), 'also when the list does not hold it');
$html = $page(['refusal' => 'Bitdefender no longer lists this threat for this client.']);
tv_check(str_contains($html, 'Bitdefender no longer lists this threat for this client.') && !str_contains($html, 'data-bd-panel-src') && str_contains($html, 'From the last check'), 'a refusal in plain words beside what was known');
foreach ([[['computer_count' => 3], 'Computers', '3 computers. GravityZone names them under incident 125.'], [['computer_count' => null], 'Computers', 'Several computers. GravityZone names them under incident 125.'],
    [['computer_count' => 1], 'Computer', '1 computer. GravityZone names it under incident 125.']] as [$over, $label, $said]) {
    tv_check(str_contains($page(['incident' => bd_test_extended(125, $over), 'agent' => null]), "<dt>$label</dt><dd>$said</dd>"), $said);
}
tv_check(str_contains($page(['incident' => bd_test_incident(123, ['action' => 'reported'])]), 'Only reported. Bitdefender did not block it.') && !str_contains($page(['incident' => bd_test_incident(123, ['action' => 'blocked'])]), 'did not block'), 'what "only reported" means');
$details = bd_test_incident_detail($binding, $incident, ['summary' => ["Story $hostile"], 'cause' => ['Because.'], 'techniques' => [['tactic' => 'Execution', 'code' => 'T1059', 'name' => 'Scripting <x>']],
    'nodes' => [bd_test_incident_node(1, ['name' => 'explorer.exe']), bd_test_incident_node(2, ['name' => $hostile, 'trigger' => true, 'command' => "run $hostile", 'path' => "C:\\$hostile", 'parent' => 'explorer.exe',
            'user' => 'EXAMPLE\\<pat>', 'pid' => 0, 'size' => 1234567, 'sha256' => str_repeat('a', 64), 'done' => ['quarantined', 'stop_failed', 'stopped']]),
        bd_test_incident_node(3, ['kind' => 'address', 'what' => 'domain', 'name' => 'bad.example.invalid', 'address' => $hostile, 'port' => 443]),
        bd_test_incident_node(4, ['kind' => 'registry', 'what' => 'registry', 'name' => 'Run', 'registry_path' => 'HKLM\\Software', 'registry_value' => 'Run', 'registry_data' => $hostile, 'at' => null])],
    'links' => [$link(1, 2), $link(2, 3)], 'detections' => [['name' => "Found $hostile", 'by' => 'Advanced Threat Control', 'at' => '2026-12-21T09:00:05Z', 'nodes' => ['n2', 'n77']]], 'cut' => ['nodes', 'text']]);
$html = $page(['details' => $details]);
tv_check(!str_contains($html, 'data-bd-panel-src') && !str_contains($html, 'From the last check') && str_contains($html, 'Read from Bitdefender at 14:31 UTC:') && preg_match('/^\s*<section id="bd-threat"/', $html) === 1, 'the live answer takes the place of the saved one');
tv_check(!str_contains($html, '<img') && !str_contains($html, '<x>') && !str_contains($html, '<pat>') && !str_contains($html, 'href="https://bad') && substr_count($html, $safe) >= 6, 'whatever the attacker wrote is only text');
preg_match_all('/href="([^"]*)"/', $html, $links);
tv_check(array_filter($links[1], static fn(string $href): bool => preg_match('/^(?:agent\.php\?id=\d+|bitdefender_threat\.php\?client_id=\d+&amp;incident=inc_[a-f0-9]{32})$/D', $href) !== 1) === [], 'the only links are Milepost\'s own');
tv_check(preg_match('/<[^>]*\s[a-z-]+=(?!")/', preg_replace('/&[a-z#0-9]+;/', '', $html)) === 0, 'every attribute has its quotes');
tv_check(str_contains($html, '<pre class="bd-command"><code id="bd-command-n2">run ' . $safe . '</code></pre>') && str_contains($html, 'data-copy="bd-command-n2"'), 'a command in a block of its own, to copy');
tv_check(str_contains($html, 'Raised the alarm') && str_contains($html, 'File quarantined') && str_contains($html, 'Program stopped') && str_contains($html, 'Program could not be stopped') && str_contains($html, '>Level 3.<'), 'what Bitdefender noticed first and what was done');
tv_check(str_contains($html, 'bd-depth-2') && strpos($html, 'Also part of this threat') > strpos($html, 'bad.example.invalid') && str_contains($html, '1,234,567 bytes') && str_contains($html, 'EXAMPLE\\&lt;pat&gt;'), 'the order it unfolded in, and the rest below it');
tv_check(str_contains($html, 'T1059') && str_contains($html, 'Scripting &lt;x&gt;') && str_contains($html, 'Dec 21, 2026 09:00:05 UTC') && str_contains($html, 'Because.'), 'the detections, the techniques and the story');
tv_check(str_contains($html, 'Bitdefender has more entries than are shown here. Open incident 123 in GravityZone to see everything.') && str_contains($html, 'Long texts are shortened'), 'what was cut');
tv_check(!str_contains($page(['details' => ['cut' => [], 'nodes' => [], 'links' => [], 'detections' => []] + $details]), 'How it unfolded'), 'an incident without entries has no empty heading');
$deep = $page(['details' => ['nodes' => array_map('bd_test_incident_node', range(1, 200)), 'links' => array_map(static fn(int $n): array => $link($n, $n + 1), range(1, 199))] + $details]);
tv_check(substr_count($deep, 'class="bd-node ') === 200 && !str_contains($deep, 'bd-depth-7'), '200 entries, none pushed off the page');
tv_check(preg_match('/customer/i', $html) === 0, 'staff pages say client');
/* ── What an administrator can do from it ── */
$own = ['nodes' => [bd_test_incident_node(1, ['parent' => 'eightwestagent.exe'])], 'links' => [], 'detections' => [['name' => 'Sample.Script', 'by' => '', 'at' => null, 'nodes' => ['n1']]]] + $details;
$can = static fn(array $set = []): array => $set + ['admin' => true, 'isolation' => true, 'exclusions' => true, 'known' => ['row' => null, 'cut' => null]];
tv_check(str_contains($page(), 'isolate a computer or stop a program, open it there') && !str_contains($page(), 'bitdefender_isolate.php'), 'nothing while it is switched off');
$html = $page(['details' => $own, 'actions' => $can()]);
tv_check(str_contains($html, 'To change its status or stop a program, open it there.') && str_contains($html, 'href="bitdefender_isolate.php?id=5"')
    && str_contains($html, 'href="bitdefender_exclude.php?client_id=21&amp;incident=' . $incident['incident_ref'] . '"'), 'cut off, and exclude');
tv_check(preg_match('/<[^>]*\s[a-z-]+=(?!")/', preg_replace('/&[a-z#0-9]+;/', '', $html)) === 0, 'every attribute still has its quotes');
$html = $page(['details' => ['cut' => []] + $own + $details, 'actions' => $can()]);
tv_check(str_contains($html, 'the folder of every program named EightWestAgent.exe here.') && str_contains($html, '<a href="bitdefender_exclusions.php">Excluded alerts</a>'), 'and that the folder is not known');
$html = $page(['details' => $details, 'actions' => $can()]);
tv_check(!str_contains($html, 'bitdefender_exclude.php') && str_contains($html, 'tell whether its own Agent started a program'), 'a list that was cut does not prove that it was another program');
$html = $page(['details' => ['cut' => [], 'detections' => [['nodes' => ['n2']] + $details['detections'][0]]] + $details, 'actions' => $can()]);
tv_check(!str_contains($html, 'bitdefender_exclude.php') && str_contains($html, 'own Agent did not start a program that set off an alert here'), 'an alert of another program can not be excluded');
$html = $page(['details' => ['cut' => [], 'detections' => [['by' => 'Hyper Detect Report'] + $own['detections'][0]]] + $own, 'actions' => $can()]);
tv_check(!str_contains($html, 'bitdefender_exclude.php') && str_contains($html, "Bitdefender&#039;s antivirus raised this alarm") && str_contains($html, 'href="bitdefender_exclusions.php"') && str_contains($html, 'Antivirus (HyperDetect)') && !str_contains($html, 'Hyper Detect Report') && str_contains($html, '<p class="bd-notice">Bitdefender doesn&#039;t give the folder') && str_contains($html, '>See the alerts that are excluded now</a>'), 'an alarm of the antivirus can not be excluded, and the card says so');
$html = $page(['details' => $own, 'actions' => $can(['admin' => false])]);
tv_check(!str_contains($html, 'bitdefender_exclude.php') && !str_contains($html, 'Cut off from the network…') && str_contains($html, 'Check whether it is cut off'), 'a technician can only look');
tv_check(!str_contains($page(['actions' => $can()]), 'bitdefender_exclude.php'), 'nor anybody before Bitdefender answered');
tv_check(str_contains($page(['agent' => null, 'actions' => $can()]), "Milepost doesn't know which of your computers this is.")
    && str_contains($page(['agent' => null, 'incident' => bd_test_extended(125, []), 'actions' => $can()]), 'This threat is on several computers.')
    && str_contains($page(['agent' => null, 'incident' => bd_test_extended(125, ['computer_count' => 1]), 'actions' => $can()]), 'GravityZone names the computer of this threat.'), 'why it can not be cut off from here');
echo "ok - $passed threat view checks passed\n";
