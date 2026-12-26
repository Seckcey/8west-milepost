<?php
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_workspace.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';
require_once __DIR__ . '/../lib/bitdefender_group_view.php';
require_once __DIR__ . '/../lib/bitdefender_customer_install_view.php';
require_once __DIR__ . '/bitdefender_form_fixture.php';
$passed = 0;
function bd_workspace_check(bool $condition, string $message): void
{
    global $passed;
    if (!$condition) { fwrite(STDERR, "FAIL: $message\n"); exit(1); }
    $passed++;
}
$refA = 'ep_' . str_repeat('a', 32);
$refB = 'ep_' . str_repeat('b', 32);
$endpoints = [
    ['endpoint_ref' => $refA, 'milepost_linked' => false, 'milepost_agent_id' => null, 'name' => 'same-hostname'],
    ['endpoint_ref' => $refB, 'milepost_linked' => false, 'milepost_agent_id' => null, 'name' => 'same-hostname'],
];
$agents = [
    ['id' => 11, 'tenant_id' => 7, 'client_id' => 21, 'is_archived' => 0],
    ['id' => 12, 'tenant_id' => 7, 'client_id' => 22, 'is_archived' => 0],
    ['id' => 13, 'tenant_id' => 8, 'client_id' => 21, 'is_archived' => 0],
    ['id' => 14, 'tenant_id' => 7, 'client_id' => 21, 'is_archived' => 1],
];
$links = [['agent_id' => 11, 'endpoint_ref' => $refA], ['agent_id' => 12, 'endpoint_ref' => $refB]];
$projection = mp_bd_workspace_links($endpoints, $links, $agents, 7);
bd_workspace_check($projection[0]['milepost_linked'] && $projection[0]['milepost_agent_id'] === 11, 'deployment receipt links the right agent');
bd_workspace_check($projection[1]['client_id'] === 22, 'the other customer remains distinct');
foreach ([13, 14, 999] as $notOwned) {
    $result = mp_bd_workspace_links($endpoints, [['agent_id' => $notOwned, 'endpoint_ref' => $refA]], $agents, 7);
    bd_workspace_check(!$result[0]['milepost_linked'], 'foreign, archived and nonexistent agents cannot be linked: ' . $notOwned);
}
$conflicting = $links;
$conflicting[] = ['agent_id' => 12, 'endpoint_ref' => $refA];
$result = mp_bd_workspace_links($endpoints, $conflicting, $agents, 7);
bd_workspace_check(!$result[0]['milepost_linked'] && $result[0]['mapping_state'] === 'needs_review', 'two agent owners cannot claim one endpoint');
bd_workspace_check(!$result[1]['milepost_linked'], 'one agent cannot claim two provider endpoints');
$partial = mp_bd_workspace_links($endpoints, $conflicting, [$agents[0]], 7);
bd_workspace_check(!$partial[0]['milepost_linked'], 'a filtered agent list cannot hide a conflicting other-client owner');
$providerConflict = $endpoints;
$providerConflict[0]['milepost_linked'] = true;
$providerConflict[0]['milepost_agent_id'] = 12;
$result = mp_bd_workspace_links($providerConflict, $links, $agents, 7);
bd_workspace_check(!$result[0]['milepost_linked'], 'provider and local disagreements remain unresolved');
$same = mp_bd_workspace_links($endpoints, [...$links, ...$links], $agents, 7);
bd_workspace_check($same[0]['milepost_linked'], 'repeated identical receipts do not create a false conflict');
// Bitdefender can keep an earlier record of a computer next to its new one.
$own = [$links[0], ['agent_id' => 11, 'endpoint_ref' => $refB]];
$contact = static fn(string $lastSeen, string $online = 'offline'): array => ['online_state' => $online, 'last_seen_at' => $lastSeen, 'observed_at' => '2026-12-20T10:00:00Z'];
$states = static fn(array $first, array $second, array $receipts): array =>
    array_column(mp_bd_workspace_links([$endpoints[0] + $first, $endpoints[1] + $second], $receipts, $agents, 7), 'mapping_state');
$early = $contact('2026-12-01T10:00:00Z');
$late = $contact('2026-12-19T10:00:00Z');
bd_workspace_check($states($early, $late, $own) === ['needs_review', 'linked'] && $states($late, $early, $own) === ['linked', 'needs_review'], 'the record that was in contact last speaks for its computer');
bd_workspace_check($states($contact('2026-12-01T10:00:00Z', 'online'), $late, $own) === ['linked', 'needs_review'], 'a computer that is online is in contact now');
bd_workspace_check($states($late, $late, $own) === ['needs_review', 'needs_review'], 'two records in contact at the same time stay unresolved');
bd_workspace_check($states($early, $late, [...$own, ['agent_id' => 12, 'endpoint_ref' => $refA]]) === ['needs_review', 'needs_review'], 'and so do two that another computer claims too');
bd_workspace_check(mp_bd_workspace_links([$endpoints[0]], $own, $agents, 7)[0]['milepost_linked'], 'a record Bitdefender no longer lists does not hide the one it does');
$noGuess = mp_bd_workspace_links($endpoints, [], $agents, 7);
bd_workspace_check(!$noGuess[0]['milepost_linked'] && !$noGuess[1]['milepost_linked'], 'matching names alone never create a link');

bd_workspace_check(mp_bd_workspace_query([]) === ['tab' => 'computers', 'client_id' => 0], 'default route is the list of computers');
bd_workspace_check(mp_bd_workspace_url() === 'bitdefender.php?tab=computers&client_id=0' && mp_bd_workspace_url('products', 21) === 'bitdefender.php?tab=products&client_id=21', 'a bare link opens the list; a named tab keeps its URL');
bd_workspace_check(MP_BD_WORKSPACE_TABS === ['computers' => 'Computers', 'threats' => 'Threats', 'detections' => 'Detections', 'products' => 'Packages', 'deployments' => 'Install history', 'billing' => 'Licenses', 'setup' => 'Client setup'],
    'the tab keys are the ones other pages link to, and the list comes first');
bd_workspace_check(mp_bd_workspace_query(['tab' => 'billing', 'client_id' => '21'])['client_id'] === 21, 'canonical client selection');
foreach ([['tenant_id' => '8'], ['client_id' => ['21']], ['client_id' => '-1'], ['client_id' => '01'], ['tab' => ['billing']], ['tab' => 'https://bad.example']] as $invalid) {
    bd_workspace_check(mp_bd_workspace_query($invalid) === null, 'invalid or tenant-supplied route rejected');
}
$one = ['tab' => 'computers', 'client_id' => '21'];
bd_workspace_check(mp_bd_workspace_query(['state' => 'look', 'q' => 'a', 'page' => '2', 'fragment' => 'computers'] + $one) === ['tab' => 'computers', 'client_id' => 21, 'fragment' => 'computers'],
    'the list takes its filter, search and page, and can be asked for alone');
foreach (['products', 'billing', 'setup'] as $name) {
    bd_workspace_check((mp_bd_workspace_query(['tab' => $name, 'fragment' => $name])['fragment'] ?? null) === $name, 'the saved part of ' . $name . ' can be asked for alone');
    bd_workspace_check(mp_bd_workspace_query(['tab' => $name, 'q' => 'a']) === null, 'only the list is searched, not ' . $name);
}
foreach ([['fragment' => 'products'] + $one, ['fragment' => ['computers']] + $one, ['tab' => 'deployments', 'fragment' => 'deployments'],
    ['agent_id' => '4', 'fragment' => 'computers'] + $one, ['agent_id' => '4', 'state' => 'look'] + $one] as $invalid) {
    bd_workspace_check(mp_bd_workspace_query($invalid) === null, 'refused: ' . json_encode($invalid));
}
bd_workspace_check(mp_bd_workspace_license(null) === 'Unavailable', 'no device license is inferred');
bd_workspace_check(mp_bd_workspace_license(['detail_state' => 'complete', 'license_state' => 'active']) === 'Active', 'current active device license is displayed');
bd_workspace_check(str_starts_with(mp_bd_workspace_license(['detail_state' => 'stale', 'license_state' => 'active']), 'Stale'), 'stale active license never displays as current');
bd_workspace_check(mp_bd_workspace_license(['detail_state' => 'unavailable', 'license_state' => 'active']) === 'Unavailable', 'unavailable evidence cannot preserve a current active claim');
bd_workspace_check(mp_bd_workspace_protection_text(['detail_state' => 'complete', 'protection_state' => 'agent_current']) === 'Security software current', 'complete protection evidence retains its provider label');
bd_workspace_check(mp_bd_workspace_protection_text(['detail_state' => 'stale', 'protection_state' => 'agent_current']) === 'Report is out of date', 'stale detail cannot advertise current security software');
bd_workspace_check(mp_bd_workspace_protection_text(['detail_state' => 'unavailable', 'protection_state' => 'agent_current']) === 'Protection evidence unavailable', 'unavailable detail cannot advertise current security software');
bd_workspace_check(mp_bd_workspace_protection_text(['detail_state' => 'complete', 'protection_state' => 'unknown']) === 'Status unknown', 'complete detail does not turn an unknown protection state into health');

$now = 1800000000;
$summary = ['usage_status' => ['state' => 'complete'], 'last_source_mode' => 'live', 'usage_month' => '2027-01',
    'sync_health' => ['last_success_at' => gmdate('c', $now - 60), 'stale_after_seconds' => 600],
    'usage_by_product' => ['gravityzone_endpoint_total' => 9, 'gravityzone_msp_secure_plus' => 9, 'unknown_future_product' => 2]];
$usage = mp_bd_workspace_usage($summary, $now);
bd_workspace_check($usage['available'] && count($usage['rows']) === 3, 'complete fresh usage retains every product');
bd_workspace_check($usage['rows'][0]['control_total'], 'aggregate endpoints are explicitly distinguished from chargeable product lines');
bd_workspace_check($usage['rows'][1]['label'] === 'Secure Plus', 'real gateway product code is translated');
bd_workspace_check(str_starts_with($usage['rows'][2]['label'], 'Unmapped'), 'unknown product quantities stay visible');
$mock = $summary; $mock['last_source_mode'] = 'mock';
bd_workspace_check(!mp_bd_workspace_usage($mock, $now)['available'], 'mock evidence cannot become production usage');
$stale = $summary; $stale['usage_status']['state'] = 'stale';
$retained = mp_bd_workspace_usage($stale, $now);
bd_workspace_check(!$retained['available'] && $retained['rows'][1]['quantity'] === 9, 'stale quantities remain reviewable without becoming zero');
bd_workspace_check(!mp_bd_workspace_usage($summary, $now + 1000)['available'], 'elapsed freshness is enforced even if the component still says complete');
$future = $summary; $future['sync_health']['last_success_at'] = gmdate('c', $now + 1000);
bd_workspace_check(!mp_bd_workspace_usage($future, $now)['available'], 'future observations cannot establish current usage');
bd_workspace_check(!mp_bd_workspace_usage(null, $now)['available'], 'missing usage remains unavailable');
bd_workspace_check(mp_bd_workspace_connection(null) === 'Connection unavailable', 'failed transport never claims a connection');
bd_workspace_check(mp_bd_workspace_connection(['configured' => false]) === 'Provider setup incomplete', 'reachable gateway does not imply configured provider');
bd_workspace_check(mp_bd_workspace_connection(['configured' => true, 'enabled' => false]) === 'Provider connection disabled', 'disabled provider remains explicit');
bd_workspace_check(mp_bd_workspace_connection(['configured' => true, 'enabled' => true, 'last_source_mode' => 'mock']) === 'Test connection', 'mock connection cannot claim production');
/* ── The page, drawn from saved answers and Milepost's own data ───────────────────────────────── */
if (!function_exists('e')) { function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); } }
if (!function_exists('csrf_token')) { function csrf_token(): string { return str_repeat('a', 64); } }
require_once __DIR__ . '/page_head_standin.php';
eval(tabs_source());   // the row of tabs, exactly as lib/render.php prints it
$uuid = '01234567-89ab-4def-8123-456789abcdef';
$answer = static fn(?array $payload, array $more = []): array => $more + ['state' => $payload === null ? 'not_connected' : 'ok', 'payload' => $payload,
    'company_ref' => '', 'customer_id' => '', 'checked_at' => $now - 360, 'level' => 'current', 'failed_at' => null, 'failure_code' => ''];
$expired = ['checked_at' => $now - 90000, 'level' => 'expired'];
$failedOnly = ['state' => 'none', 'payload' => null, 'checked_at' => null, 'level' => 'none', 'failed_at' => $now - 60, 'failure_code' => 'busy'];
$model = ['user' => ['role' => 'admin'], 'clientLead' => '', 'clientId' => 0, 'client' => null, 'now' => $now, 'csrf' => str_repeat('a', 64), 'connected' => true,
    'customerVisible' => true, 'notice' => null, 'clients' => [['id' => 21, 'name' => 'Harbor <b>Dental</b>', 'suite_customer_id' => $uuid]], 'clientNames' => [21 => 'Harbor <b>Dental</b>']];
$tab = static fn(string $name, array $more = [], int $client = 0): array => $more
    + ['query' => ['tab' => $name, 'client_id' => $client], 'clientId' => $client, 'client' => $client > 0 ? $model['clients'][0] : null] + $model;
$show = static function (array $m): string { ob_start(); mp_bd_workspace_render($m); return str_replace("\r\n", "\n", (string)ob_get_clean()); };
$part = static function (array $m): string { ob_start(); mp_bd_workspace_results($m); return trim(str_replace("\r\n", "\n", (string)ob_get_clean())); };
$hasSection = static fn(string $html, string $name, int $client): bool => str_contains($html, 'data-bd-tab="' . $name . '" data-bd-client="' . $client . '"')
    && str_contains($html, 'data-bd-src="bitdefender.php?tab=' . $name . '&amp;client_id=' . $client . '&amp;fragment=' . $name . '"')
    && str_contains($html, 'data-bd-check-now hidden') && substr_count($html, 'assets/js/bitdefender-saved.js') === 1;

// Install history is Milepost's own data: nothing on it is about a check, and nothing is asked in the background.
$history = $tab('deployments', ['deployments' => [], 'waitingRequests' => null], 21);
$html = $show($history);
bd_workspace_check(!str_contains($html, 'data-bd-saved') && !str_contains($html, 'Account report') && !str_contains($html, 'hecked')
    && str_contains($html, 'No deployment receipts in this view.') && str_contains($html, 'A finished installation does not prove that the computer is protected now.'), 'Install history shows Milepost\'s own data only');
bd_workspace_check(str_contains($show(['deployments' => null] + $history), 'Deployment history is unavailable.'), 'an unreadable history says so');
bd_workspace_check(!str_contains($html, '<b>Dental') && str_contains($html, '<p class="bd-scope">Viewing Harbor &lt;b&gt;Dental&lt;/b&gt;</p>'), 'client names are escaped');
bd_workspace_check(!str_contains($show(['deployments' => []] + $tab('deployments', ['waitingRequests' => null])), 'bd-scope'), 'all clients are not named as one');
$rowFor = static fn(array $m): string => preg_match('~<nav class="seg mp-tabs"[^>]*>.*?</nav>~s', $show($m), $found) === 1 ? $found[0] : '';
$row = $rowFor($history);
bd_workspace_check(substr_count($row, 'client_id=21') === 5 && str_contains($row, '<a class="seg-btn is-on" href="bitdefender.php?tab=deployments&amp;client_id=21" data-tab="deployments" aria-current="page">Install history</a>')
    && str_contains($row, 'href="bitdefender.php?tab=setup&amp;client_id=21" data-tab="setup">Client setup</a><a class="seg-btn" href="security.php">Detailed reports</a>'),
    'for one client every part keeps that client, the part showing is marked, and Client setup comes before the detailed reports');
bd_workspace_check(str_contains($rowFor(['provider' => 'North & Co'] + $history), 'href="security.php">North &amp; Co&#039;s own account</a>'), 'they are named for the account they cover');
bd_workspace_check($rowFor(['user' => ['role' => 'viewer']] + $history) === '', 'a reader the rail would not show Protection to is offered no row');
$lead = '<div class="client-lead no-print"><nav class="mp-crumbs" aria-label="Breadcrumb"></nav><nav class="seg mp-tabs" aria-label="Harbor Dental">the client row</nav></div>';
$led = $show(['clientLead' => $lead] + $history);
bd_workspace_check(substr_count($led, $lead) === 1 && strpos($led, $lead) < strpos($led, '<div class="bd-heading">')
    && strpos($led, '<div class="bd-heading">') < strpos($led, 'aria-label="Protection sections"') && !str_contains($show(['clientLead' => ['not', 'markup']] + $history), 'client-lead'),
    'one client\'s crumb and row lead the page, above Protection\'s head and its own row');
bd_workspace_check(str_contains($html, 'assets/css/bitdefender.css?v=19') && str_contains($html, 'assets/js/bitdefender.js?v=8'), 'the changed stylesheet and script have new versions');
foreach ([[true, 'status'], [false, 'alert']] as [$ok, $role]) {
    bd_workspace_check(str_contains($show(['notice' => ['ok' => $ok, 'message' => 'Said <i>so</i>.']] + $history), '<p class="bd-notice" role="' . $role . '">Said &lt;i&gt;so&lt;/i&gt;.</p>'), 'what a change said, as ' . $role);
}

// Licenses: the account's figures, never as one client's.
$account = ['configured' => true, 'enabled' => true, 'license_evidence' => ['used_slots' => 9, 'total_slots' => 20, 'state' => 'complete', 'observed_at' => gmdate('c', $now - 60),
    'edr_available' => 'yes', 'mdr_service_state' => 'no', 'mdr_company_enrollment_state' => 'unknown']] + $summary;
$html = $show($tab('billing', ['summary' => $answer($account)]));
bd_workspace_check($hasSection($html, 'billing', 0) && str_contains($html, 'Reported license slots used') && str_contains($html, 'Secure Plus') && str_contains($html, 'Checked 6 minutes ago (')
    && str_contains($html, 'Account report: Connected account'), 'the saved account report with the time of its check');
$html = $show($tab('billing', ['summary' => $answer($account)], 21));
bd_workspace_check(str_contains($html, 'Client-level license usage is not connected yet.') && !str_contains($html, 'Reported license slots used') && !str_contains($html, 'data-bd-saved'),
    'one client never inherits the account\'s license counts');
bd_workspace_check(!str_contains($html, 'method="post"'), 'and changes nothing');
foreach ([[null, 'Not checked yet.'], [$failedOnly, 'Bitdefender could not be read for this yet.'], [$answer($account, $expired), 'That is too long ago to show.']] as [$saved, $said]) {
    $html = $show($tab('billing', ['summary' => $saved]));
    bd_workspace_check(str_contains($html, $said) && !str_contains($html, 'Secure Plus') && !str_contains($html, 'license slots used') && str_contains($html, 'data-bd-check-now'), 'no usable account report: ' . $said);
}
bd_workspace_check(str_contains($html, 'Last checked Jan 14, 07:00 UTC.'), 'an answer too old to show still says when it was');
$failed = $show($tab('billing', ['summary' => $answer($account, ['failed_at' => $now - 60, 'failure_code' => 'slow'])]));
bd_workspace_check(str_contains($failed, 'Checked 6 minutes ago (') && str_contains($failed, 'failed: Bitdefender took too long to answer. The earlier answer is shown.') && str_contains($failed, 'Secure Plus'),
    'a failed check stands beside the older answer');
bd_workspace_check(str_contains($show($tab('billing', ['summary' => $answer(['last_source_mode' => 'mock'] + $account)])), '<strong>Test evidence</strong>'), 'test data says so');
bd_workspace_check(str_contains($show($tab('billing', ['summary' => null, 'connected' => false])), 'Bitdefender reports are unavailable.'), 'a workspace without a connection says so');

// Packages.
$package = ['package_ref' => 'pkg_' . str_repeat('c', 32), 'name' => 'AV <i>one</i>', 'description' => '', 'removes_competitors' => 'yes', 'observed_at' => gmdate('c', $now),
    'modules' => ['antimalware' => 'enabled'] + array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled')];
$html = $show($tab('products', ['packages' => $answer([$package]), 'deployEnabled' => true], 21));
bd_workspace_check($hasSection($html, 'products', 21) && str_contains($html, 'AV &lt;i&gt;one&lt;/i&gt;') && !str_contains($html, '<i>one') && str_contains($html, 'data-bd-modules="antimalware"')
    && str_contains($html, 'Checked 6 minutes ago (') && !str_contains($html, 'Account report') && !str_contains($html, 'method="post"'), 'saved packages, and nothing to submit');
bd_workspace_check(str_contains($html, 'data-bd-filter-count aria-live="polite">1 package</p>')
    && str_contains($show($tab('products', ['packages' => $answer([$package, $package]), 'deployEnabled' => true], 21)), 'aria-live="polite">2 packages</p>'), 'one package is not "1 packages"');
foreach ([[$answer(null), 'Client installation packages are not connected yet.'], [null, 'Not checked yet.'], [$failedOnly, 'Bitdefender could not be read for this yet.'],
    [$answer([$package], $expired), 'That is too long ago to show.'], [$answer([]), 'No eligible Windows packages were reported.']] as [$saved, $said]) {
    $html = $show($tab('products', ['packages' => $saved, 'deployEnabled' => true], 21));
    bd_workspace_check(str_contains($html, $said) && !str_contains($html, 'AV &lt;i') && (str_contains($html, 'bitdefender.php?tab=setup&amp;client_id=21">Open Client setup</a>') === in_array($said,
        ['Client installation packages are not connected yet.', 'No eligible Windows packages were reported.'], true)), 'packages: ' . $said);
}
foreach ([['client' => ['suite_customer_id' => null] + $model['clients'][0]], ['customerVisible' => false]] as $unready) {
    bd_workspace_check(str_contains($show($unready + $tab('products', ['packages' => null, 'deployEnabled' => true], 21)), 'Client installation packages are not connected yet.'),
        'a client that cannot have packages is not "not checked yet"');
}
$html = $show($tab('products', ['packages' => null, 'deployEnabled' => false]));
bd_workspace_check(str_contains($html, 'Deployment connection is not enabled.') && !str_contains($html, 'Not checked yet'), 'a switched off deployment connection says so');

// Client setup: the company connection, the automatic setup, the EDR choice, and what was created.
$company = static fn(string $c, string $name): array => ['company_ref' => 'cmp_' . str_repeat($c, 32), 'display_name' => $name, 'verified_at' => gmdate('c', $now - 360), 'available' => true];
$free = $answer(['companies' => [$company('a', 'Free')['company_ref'] => $company('a', 'Free <u>Co</u>')], 'bindings' => [], 'assigned' => []]);
$bound = $answer(['companies' => [$company('b', 'Mine')['company_ref'] => $company('b', 'Mine Co')], 'assigned' => [$company('b', '')['company_ref'] => $uuid],
    'bindings' => [$uuid => ['customer_id' => $uuid, 'company_ref' => $company('b', '')['company_ref'], 'mapping_revision' => 1]]]);
$plan = $answer(['subscription' => ['protection_model' => 'mspSecurePlus', 'expired' => false, 'observed_at' => gmdate('c', $now)], 'changeable_to' => []]);
$op = static fn(string $kind, string $state): array => ['operation_ref' => 'op_' . str_repeat('d', 32), 'kind' => $kind, 'name' => 'Made <b>' . $kind . '</b>', 'state' => $state, 'error_code' => '', 'rejection_code' => ''];
$setup = static fn(array $more = []): array => $tab('setup', $more + ['companies' => $free, 'plan' => $plan, 'creations' => $answer([]), 'customerCanMap' => true, 'canProvision' => true,
    'autoVisible' => true, 'autoRequests' => [], 'edrChoice' => ['edr_mode' => 'off']], 21);
$html = $show($setup());
bd_workspace_check($hasSection($html, 'setup', 21) && str_contains($html, 'Checked 6 minutes ago (') && str_contains($html, 'Free &lt;u&gt;Co&lt;/u&gt;') && !str_contains($html, '<u>Co')
    && !str_contains($html, 'Account report'), 'the saved company list with the time of its check');
preg_match_all('~<form method="post" action="([^"]*)"~', $html, $actions);
bd_workspace_check(array_values(array_unique($actions[1])) === ['bitdefender_provision.php', 'bitdefender.php?tab=setup&amp;client_id=21'] || array_values(array_unique($actions[1])) === ['bitdefender.php?tab=setup&amp;client_id=21', 'bitdefender_provision.php'],
    'changes are submitted to Client setup and to the creation page only');
bd_workspace_check(str_contains($html, 'value="connect_client"') && str_contains($html, 'Create in GravityZone &amp; Connect') && str_contains($html, 'value="setup_provision"')
    && !str_contains($html, '<summary class="btn-primary">Create package</summary>') && str_contains($html, 'Choose the Bitdefender company that belongs to this client.'), 'an unconnected client: choose a company, create one, or let Milepost set it up');
$none = $answer(['companies' => [], 'bindings' => [], 'assigned' => []]);
$html = $show($setup(['companies' => $none]));
bd_workspace_check(str_contains($html, 'There is no free Bitdefender company to choose. Press Create in GravityZone &amp; Connect to make one for this client.') && !str_contains($html, 'Choose the Bitdefender company')
    && !str_contains($html, 'form above'), 'nothing to choose from: only what can be done is said');
$html = $show($setup(['companies' => $none, 'canProvision' => false]));
bd_workspace_check(str_contains($html, 'There is no free Bitdefender company to choose. An administrator can enable company creation or refresh the company connection.') && !str_contains($html, 'Create in GravityZone'),
    'and who can change it when nobody may create one here');
$html = $show($setup());
bd_workspace_check(str_contains($html, 'EDR: Off') && str_contains($html, 'Plan: Secure Plus') && str_contains($html, 'Save EDR choice') && str_contains($html, 'EDR is off for this client. An administrator chose this.'),
    'the EDR choice with the saved plan');
$html = $show($setup(['companies' => $bound, 'creations' => $answer([$op('package', 'unknown'), $op('company', 'succeeded')])]));
bd_workspace_check(str_contains($html, 'Mine Co') && str_contains($html, 'Connected and verified') && !str_contains($html, 'value="connect_client"') && !str_contains($html, 'value="setup_provision"')
    && str_contains($html, '<summary class="btn-primary">Create package</summary>') && !str_contains($html, 'Create Package'), 'a connected client can get a package, not another company');
bd_workspace_check(str_contains($html, 'Made &lt;b&gt;package&lt;/b&gt;') && substr_count($html, '>Review existing package</a>') === 1 && substr_count($html, '>Check result</button>') === 1
    && str_contains($html, '<details class="bd-package bd-provision-history" open data-bd-open>'), 'creation results with the next step of an unfinished one');
$html = $show($setup(['companies' => null, 'plan' => null, 'creations' => $failedOnly]));
bd_workspace_check(!str_contains($html, 'value="connect_client"') && !str_contains($html, 'value="setup_provision"') && str_contains($html, 'Not checked yet.') && str_contains($html, 'Plan: not checked yet. Milepost checks this in the background. You can save the EDR choice without it.')
    && str_contains($html, 'What was created before is not known yet.'), 'nothing is offered on a connection nobody checked');
// What went wrong with the plan stands where the plan does, and nowhere else.
$planPart = static fn(string $html): string => preg_match('~<section class="bd-package bd-edr".*?</section>~s', $html, $found) === 1 ? $found[0] : '';
$tried = 'The last try, 1 minute ago (' . gmdate('H:i', $now - 60) . ' UTC), failed: Bitdefender was busy.';
$html = $show($setup(['companies' => $bound, 'plan' => $failedOnly]));
bd_workspace_check(str_contains($planPart($html), '<p>Plan: not known yet. You can save the EDR choice without it.</p>') && str_contains($planPart($html), $tried . ' Milepost keeps trying.')
    && substr_count($html, 'The last try') === 1 && !str_contains($html, 'data-bd-failed') && str_contains($html, 'Save EDR choice'), 'a plan that could not be read is said beside the EDR choice only');
$html = $show($setup(['companies' => $bound, 'plan' => ['failed_at' => $now - 60, 'failure_code' => 'busy'] + $plan]));
bd_workspace_check(str_contains($planPart($html), 'Plan: Secure Plus') && str_contains($planPart($html), $tried . ' The earlier answer is shown. Milepost keeps trying.') && !str_contains($html, 'without it')
    && !str_contains($html, 'data-bd-failed'), 'an earlier plan stays, with what went wrong since');
$html = $show($setup(['companies' => $bound, 'plan' => ['checked_at' => $now - 7200, 'level' => 'late'] + $plan]));
bd_workspace_check(str_contains($html, 'Checked 2 hours ago (') && str_contains($html, 'This check is older than usual.'), 'an older plan is never shown under a newer time');
$html = $show($setup(['companies' => ['failed_at' => $now - 60, 'failure_code' => 'busy'] + $bound, 'plan' => $failedOnly]));
bd_workspace_check(str_contains($html, 'data-bd-failed>The last try to read the company list, 1 minute ago (') && substr_count($html, 'The last try') === 2, 'the notice above is about the rest');
$html = $show($setup(['companies' => ['level' => 'expired', 'checked_at' => $now - 90000] + $bound]));
bd_workspace_check(!str_contains($html, 'Connected and verified') && str_contains($html, 'That is too long ago to show.'), 'an old connection is not shown as verified');
$tech = $show(['user' => ['role' => 'tech'], 'customerCanMap' => false, 'canProvision' => false] + $setup(['plan' => $failedOnly]));
bd_workspace_check(!str_contains($tech, 'method="post"') && !str_contains($tech, 'Plan:') && !str_contains($tech, 'The last try') && str_contains($tech, 'EDR: Off') && !str_contains($tech, 'Creation results') && !str_contains($tech, 'What was created'), 'a technician sees the state and changes nothing');
$html = $show($tab('setup', ['companies' => $bound]));
bd_workspace_check($hasSection($html, 'setup', 0) && str_contains($html, 'Harbor &lt;b&gt;Dental&lt;/b&gt;') && str_contains($html, 'Mine Co') && !str_contains($html, 'method="post"')
    && !str_contains($html, '#client-connection'), 'all clients: where each one stands, and nothing to submit');
bd_workspace_check(str_contains($show(['customerVisible' => false] + $tab('setup', ['companies' => null])), 'Company connections are not enabled.'), 'a workspace without company connections says so');
bd_workspace_check(str_contains($show($setup(['autoRequests' => null])), 'Automatic Bitdefender setup status is unavailable.'), 'an unreadable setup queue says so');

// The part a script asks for again is exactly the part the page draws.
foreach ([$setup(), $tab('billing', ['summary' => $answer($account)]), $tab('products', ['packages' => $answer([$package]), 'deployEnabled' => true], 21), $tab('setup', ['companies' => $bound])] as $m) {
    $fragment = $part($m);
    bd_workspace_check(str_starts_with($fragment, '<div data-bd-saved-results>') && str_ends_with($fragment, '</div>') && str_contains($show($m), $fragment) && !str_contains($fragment, '<script'),
        'the fragment of ' . $m['query']['tab']);
}

// One chosen computer: what is known already, and the place for the live review. Nothing can be installed from this page itself.
$pc = ['id' => 4, 'client_id' => 21, 'tenant_id' => 7, 'is_archived' => 0, 'display_name' => '', 'hostname' => '<i>pc</i>', 'os_name' => 'Windows 11', 'agent_version' => '1.40.2', 'last_seen_at' => null, 'capabilities_json' => '[]'];
$state = ['key' => 'unprotected', 'label' => MP_BD_COMPUTER_STATES['unprotected'], 'why' => 'Not <b>listed</b>.', 'since' => null, 'av_status' => null, 'notes' => []];
$list = ['rows' => [], 'counts' => array_fill_keys(array_keys(MP_BD_COMPUTER_STATUSES), 0), 'total' => 0, 'covered' => 0, 'no_av' => 0, 'matches' => 0, 'page' => 1, 'pages' => 1, 'oldest' => $now - 360, 'newest' => $now - 360,
    'late' => 0, 'failed' => [], 'unlinked' => null, 'reported' => null, 'active_licenses' => null, 'report' => 'ok', 'account' => null, 'chosen' => ['agent' => $pc, 'state' => $state]];
$computers = static fn(array $more = []): array => $more + $tab('computers', ['list' => $list, 'view' => ['state' => '', 'q' => '', 'page' => 1], 'computer' => null, 'installNotice' => null], 21);
$chosen = $computers(['query' => ['tab' => 'computers', 'client_id' => 21, 'agent_id' => 4], 'computer' => $pc]);
$html = $show($chosen);
bd_workspace_check(str_contains($html, '<section id="client-installation" class="bd-package" data-bd-panel-src="bitdefender_review.php?client_id=21&amp;agent_id=4&amp;fragment=1" data-bd-panel="bitdefender-review"')
    && str_contains($html, '<noscript><a class="btn-primary" href="bitdefender_review.php?client_id=21&amp;agent_id=4">Open the live review</a></noscript>'), 'the live review is loaded from its own address, or opened there without a script');
bd_workspace_check(str_contains($html, 'data-bd-failure="Milepost could not read this client&#039;s Bitdefender report just now ({time} UTC). Nothing can be installed until that works."')
    && str_contains(explode('<section id="client-installation"', $html)[0], '<p class="sr-only" role="status" data-bd-announce="The live review of &lt;i&gt;pc&lt;/i&gt; is ready."></p>'), 'what is said when it fails, and when it is there, outside the part it replaces');
bd_workspace_check(str_contains($html, 'Install Bitdefender on &lt;i&gt;pc&lt;/i&gt;') && str_contains($html, 'data-bd-last-known') && str_contains($html, 'Not &lt;b&gt;listed&lt;/b&gt;.') && preg_match('~<strong>From the last check, 6 minutes ago \(\d\d:\d\d UTC\):</strong>~', $html) === 1, 'until then the page shows what is known and when it was checked');
$knownLine = static function (?int $checked, string $why) use ($show, $chosen, $list, $pc, $state): string {
    $html = $show(['list' => ['oldest' => $checked, 'newest' => $checked, 'chosen' => ['agent' => $pc, 'state' => ['why' => $why] + $state]] + $list] + $chosen);
    return preg_match('~data-bd-last-known>(.*?)</div>~s', $html, $found) === 1 ? trim(preg_replace('/\s+/', ' ', strip_tags($found[1]))) : '';
};
$clock = gmdate('H:i', $now - 360);
foreach (["This client's Bitdefender report (checked $clock UTC) does not list this computer." => "This client's Bitdefender does not list this computer.",
    'Bitdefender reports this computer is protected and up to date (checked Dec 21, 18:31 UTC).' => 'Bitdefender reports this computer is protected and up to date.',
    'Bitdefender is installed, but its license is expired.' => 'Bitdefender is installed, but its license is expired.'] as $why => $said) {
    bd_workspace_check(html_entity_decode($knownLine($now - 360, $why), ENT_QUOTES) === "From the last check, 6 minutes ago ($clock UTC): No 8 West Bitdefender $said", "the time is given once: $said");
}
bd_workspace_check($knownLine(null, 'Not checked yet.') === 'From the last check: No 8 West Bitdefender Not checked yet.', 'and none where there was no check');
bd_workspace_check(!str_contains($html, 'method="post"') && !str_contains($html, 'review_token') && !str_contains($html, 'package_ref') && !str_contains($html, 'INSTALL BITDEFENDER'), 'before the review there is no package choice and nothing to submit');
bd_workspace_check(!str_contains($html, 'assets/js/bitdefender-saved.js') && str_contains($html, 'assets/js/bitdefender-panel.js') && str_contains($html, '<h2 id="client-computers">'), 'the client\'s list stays below, without its background check');
$installable = static fn(int $id): array => ['agent' => ['id' => $id] + $pc, 'state' => $state, 'no_av' => false, 'client' => 'Dune', 'name' => "pc-$id",
    'status' => ['key' => 'unprotected', 'label' => 'No 8 West Bitdefender', 'sentence' => 'Not listed.', 'button' => 'install', 'notes' => []]];
$two = ['rows' => [$installable(4), $installable(5)], 'total' => 2, 'matches' => 2] + $list;
bd_workspace_check(substr_count($show($computers(['list' => $two])), 'name="agent_ids[]"') === 2, 'several computers can be chosen in the client\'s list');
$below = $show(['list' => $two] + $chosen);
bd_workspace_check(!str_contains($below, 'agent_ids') && !str_contains($below, 'bd-group') && substr_count($below, 'data-bd-computer-row') === 2, 'but not below a chosen computer: the script that counts them is not on that page');
bd_workspace_check(str_contains($show(['installNotice' => ['ok', 'Queued <b>now</b>.']] + $chosen), '<p role="status" class="bd-notice">Queued &lt;b&gt;now&lt;/b&gt;.</p>'), 'what the installation said is shown at once');
$gone = $show(['installNotice' => ['err', 'This computer is unavailable.'], 'computer' => null] + $chosen);
bd_workspace_check(str_contains($gone, '<p role="alert" class="alert">This computer is unavailable.</p>') && !str_contains($gone, 'data-bd-panel-src') && !str_contains($gone, 'bitdefender-panel.js'), 'a computer that is gone has a notice and no review');
$html = $show($computers());
bd_workspace_check(!str_contains($html, 'bd-scope') && str_contains($html, 'Computers for Harbor &lt;b&gt;Dental&lt;/b&gt;</h2>'), 'the list names its client in its heading, and only there');
bd_workspace_check(preg_match('~<details class="bd-abilities"><summary>What Milepost can and can.t do with Bitdefender</summary>(.*?)</details>~s', $html, $abilities) === 1
    && str_contains($abilities[1], 'Install on a computer that is offline as soon as it is back, for up to 7 days.')
    && str_contains($abilities[1], 'up to 10 of one client at once. Admins and technicians can do that.') && substr_count($abilities[1], '<h2>Milepost can') === 2, 'what Milepost can and can\'t do is one click away');
foreach ([false, true] as $on) {
    $html = $show($computers(['threats' => true, 'isolation' => $on, 'exclusions' => $on]));
    bd_workspace_check(str_contains($html, 'Isolate a computer, stop a program') === !$on && str_contains($html, '<li>Stop a program or change an incident.') === $on
        && str_contains($html, 'Cut a computer off from the network and reconnect it.') === $on && str_contains($html, "an alert that Milepost's own Agent sets off.") === $on, 'cutting off and excluding ' . ($on ? 'are' : 'are not') . ' among them');
}
// The three things on a computer's own page, each with its own switch. Without a switch nothing is promised.
$can = ['modules' => "Show Bitdefender's modules on a Windows computer, and switch some of them while all the others are on.", 'logs' => "Collect Bitdefender's logs from a Windows computer.", 'uninstall' => 'Uninstall Bitdefender from a Windows computer.'];
foreach ([[], ['modules'], ['logs'], ['uninstall'], ['modules', 'logs', 'uninstall']] as $parts) {
    $html = $show($computers(['parts' => $parts]));
    foreach ($can as $ability => $says) {
        bd_workspace_check(str_contains($html, "<li>$says An admin does that.</li>") === in_array($ability, $parts, true), "$ability among what Milepost can, with " . (implode(', ', $parts) ?: 'nothing'));
    }
    $uninstall = in_array('uninstall', $parts, true);
    $modules = in_array('modules', $parts, true);
    bd_workspace_check(str_contains($html, '<li>Uninstall Bitdefender.</li>') === !$uninstall
        && str_contains($html, '<li>Uninstall Bitdefender from a Windows server.</li>') === $uninstall
        && str_contains($html, "<li>Switch Bitdefender's modules on a Windows server.</li>") === $modules, 'and what it can\'t, with ' . (implode(', ', $parts) ?: 'nothing'));
}
$html = $show($computers(['threats' => false, 'exclusions' => true]));
bd_workspace_check(str_contains($html, 'Show the <a href="bitdefender_exclusions.php">excluded alerts</a>, and where each one is removed.') && !str_contains($html, "Milepost's own Agent sets off."), 'without threats nothing can be excluded, but what is there can be seen');
bd_workspace_check($hasSection($html, 'computers', 21) && !str_contains($html, 'data-bd-panel-src') && !str_contains($html, 'bitdefender-panel.js'), 'the list alone has no review');
$said = ['error' => null, 'computers' => [['agent_id' => 4, 'name' => '<i>pc</i>', 'ok' => true, 'outcome' => 'started', 'message' => ''], ['agent_id' => 5, 'name' => 'pc-5', 'ok' => false, 'outcome' => null, 'message' => 'It has an <b>open</b> question.']]];
$started = $show($computers(['groupResults' => [$said, ['error' => 'Choose at most 10 computers at a time.', 'computers' => []]]]));
bd_workspace_check(str_contains($started, 'Installation started on 1 of 2 computers.') && str_contains($started, 'It has an &lt;b&gt;open&lt;/b&gt; question.') && str_contains($started, 'Choose at most 10 computers at a time.')
    && strpos($started, 'Installation started') < strpos($started, 'id="client-computers"') && !str_contains($html, 'Installation started'), 'what came of several installations stands above the list, once');
bd_workspace_check(str_contains($show($computers(['connected' => false])), 'Bitdefender reports are unavailable.') && !str_contains($html, 'Bitdefender reports are unavailable.'), 'a workspace without a connection says so above its list');

$script = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../public/assets/js/bitdefender.js'));
foreach (['[data-bd-filter]', '[data-bd-modules]', '[data-bd-client-filters]', '[data-bd-client-row]'] as $hook) {
    bd_workspace_check(str_contains($script, $hook), 'the script still reads ' . $hook);
}
bd_workspace_check(!str_contains($script, 'innerHTML') && !str_contains($script, 'fetch('), 'the script writes text, never markup, and asks nothing');

/* ── One protection state per managed computer ───────────────────────────────────────────────── */
$at = 1800000000;
$liveSummary = ['last_source_mode' => 'live', 'sync_health' => ['last_success_at' => gmdate('c', $at - 60), 'stale_after_seconds' => 600]];
bd_workspace_check(mp_bd_workspace_report_fresh($liveSummary, $at), 'a live report inside its limit is fresh');
bd_workspace_check(!mp_bd_workspace_report_fresh($liveSummary, $at + 601) && !mp_bd_workspace_report_fresh($liveSummary, $at - 400)
    && !mp_bd_workspace_report_fresh(null, $at) && !mp_bd_workspace_report_fresh(['last_source_mode' => 'mock'] + $liveSummary, $at)
    && !mp_bd_workspace_report_fresh(['last_source_mode' => 'live', 'sync_health' => ['last_success_at' => 'never', 'stale_after_seconds' => 600]], $at)
    && !mp_bd_workspace_report_fresh(['last_source_mode' => 'live', 'sync_health' => ['last_success_at' => gmdate('c', $at), 'stale_after_seconds' => 0]], $at),
    'an old, future, missing, test or limitless report is not fresh');
$ok = ['report' => ['state' => 'ok'], 'platform' => 'windows'];
$verdict = static fn(?array $endpoint, array $context): array => mp_bd_protection_status(['endpoint' => $endpoint] + $context, $at);
$key = static fn(?array $endpoint, array $context): string => $verdict($endpoint, $context)['key'];
$detail = static fn(string $detailState, string $protection, array $more = []): array =>
    ['detail_state' => $detailState, 'protection_state' => $protection, 'observed_at' => gmdate('c', $at)] + $more;
bd_workspace_check($key($detail('complete', 'agent_current'), $ok) === 'protected', 'a complete detailed report that says current is Protected');
bd_workspace_check($key($detail('complete', 'agent_current'), ['account_endpoint' => ['protection_state' => 'stale']] + $ok) === 'protected', 'a complete detailed report does not depend on the account report');
foreach (['attention_required', 'not_enrolled', 'stale', 'unknown', 'something_new'] as $other) {
    bd_workspace_check($key($detail('complete', $other), $ok) === 'look', 'a complete report that says ' . $other . ' is never Protected');
}
foreach (['stale', 'unavailable', 'partial', ''] as $weak) {
    bd_workspace_check($key($detail($weak, 'agent_current'), $ok) === 'look', 'a detailed report that is "' . $weak . '" cannot make a computer Protected');
    bd_workspace_check($verdict($detail($weak, 'agent_current'), $ok)['why'] === 'Bitdefender has this computer, but its details could not be read (Jan 15).', 'details include their actual observation date');
}
bd_workspace_check($key($detail('complete', 'agent_current', ['product_outdated' => true]), $ok) === 'look', 'software reported out of date is a look, even when the report says current');
$row = ['protection_state' => 'agent_current', 'last_seen_at' => gmdate('c', $at)];
$disconnected = ['report' => ['state' => 'not_connected']];
bd_workspace_check($key(null, ['account_endpoint' => $row] + $disconnected) === 'protected', 'a fresh account row can cover a disconnected client');
foreach ([null, gmdate('c', $at - 31 * 86400)] as $seen) {
    bd_workspace_check($key(null, ['account_endpoint' => ['last_seen_at' => $seen] + $row] + $disconnected) === 'unknown', 'an old or undated account row cannot protect');
}
bd_workspace_check($key(['protection_state' => 'attention_required'], $ok) === 'look' && $key([], $ok) === 'look', 'a row that says anything else, or nothing, is a look');
bd_workspace_check($key(null, $ok) === 'unprotected' && $verdict(null, $ok)['why'] === "This client's Bitdefender report (checked 08:00 UTC) does not list this computer.", 'a readable report names the product and check time');
bd_workspace_check($key(null, ['report' => ['state' => 'unavailable']]) === 'unknown' && $key(null, []) === 'unknown', 'reports not read: nobody can tell');
bd_workspace_check($key(null, ['report' => ['state' => 'no_client']]) === 'unknown', 'a computer with no client has no report');
foreach ([null, $row, $detail('complete', 'agent_current')] as $any) {
    bd_workspace_check($key($any, ['report' => ['state' => 'mock']]) === 'unknown', 'test data cannot establish coverage');
}
bd_workspace_check(array_diff_key(MP_BD_COMPUTER_STATUSES, MP_BD_STATE_TAGS) === [] && count(MP_BD_STATE_TAGS) === count(MP_BD_COMPUTER_STATUSES)
    && array_keys(MP_BD_COMPUTER_STATES) === ['unprotected', 'look', 'protected', 'unknown']
    && count(array_keys(MP_BD_STATE_TAGS, 'tag-st-resolved', true)) === 1 && MP_BD_STATE_TAGS['protected'] === 'tag-st-resolved', 'every state has a tag and only Protected is green');

// A provider computer with no link, or with links that disagree, that carries a managed computer's name.
bd_workspace_check($key(null, ['possible_match' => true] + $ok) === 'look'
    && $verdict(null, ['possible_match' => true] + $ok)['why'] === "Not linked: a computer in this client's Bitdefender has this name. Check before installing.",
    'an unlinked provider computer with this name: a look, not Not protected');
bd_workspace_check($key(null, ['possible_match' => true, 'report' => ['state' => 'unavailable']]) === 'unknown'
    && $key(null, ['possible_match' => true, 'report' => ['state' => 'no_client']]) === 'unknown'
    && $key(null, ['possible_match' => true, 'report' => ['state' => 'mock']]) === 'unknown', 'a name never outranks an unread report, missing client, or test data');
bd_workspace_check(mp_bd_workspace_match_names('NO-REPORT.harbor.example', ' No-Report ', '') === ['no-report.harbor.example', 'no-report'] && mp_bd_workspace_match_names('', '  ') === [], 'names are compared lower-cased, whole and by host part');
// With one client's computers only, the projection reads a computer linked to another client as unlinked;
// against every computer it does not. The assembler excludes claims outside its selection from name matches.
$twoClients = [['id' => 11, 'tenant_id' => 7, 'client_id' => 21, 'is_archived' => 0], ['id' => 12, 'tenant_id' => 7, 'client_id' => 22, 'is_archived' => 0]];
$oneLink = [['agent_id' => 12, 'endpoint_ref' => $refB]];
bd_workspace_check(!mp_bd_workspace_links($endpoints, $oneLink, [$twoClients[0]], 7)[1]['milepost_linked'] && mp_bd_workspace_links($endpoints, $oneLink, $twoClients, 7)[1]['milepost_linked'],
    'another client\'s linked computer is unlinked only when its owner is left out of the list');

// The actual replacement section: three named POST forms only, a blank OLD choice, no form while off.
$packageFacts = ['modules' => array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'unknown'), 'warnings' => [], 'removes_competitors' => 'no'];
$replacementContext = ['may_request' => true, 'packages' => [['package_ref' => 'pkg_' . str_repeat('c', 32), 'name' => '<b>AV</b>'] + $packageFacts, ['package_ref' => 'pkg_' . str_repeat('f', 32), 'name' => 'Other'] + $packageFacts]];
$replacementModel = ['installationAgent' => ['id' => 12, 'display_name' => '', 'hostname' => 'NEW-PC'], 'installationReview' => str_repeat('b', 48), 'installationReplacement' => ['enabled' => true, 'step' => null,
    'candidates' => [['agent_id' => 11, 'name' => '<script>old</script>']]]];
$render = static function (array $model, array $context): string { ob_start(); bd_customer_replacement_render($model, $context); return (string)ob_get_clean(); };
$html = $render($replacementModel, $replacementContext);
bd_workspace_check(substr_count($html, 'method="post"') === 1 && str_contains($html, 'name="action" value="replacement_propose"')
    && str_contains($html, '<option value="" selected>Choose the old computer</option>') && str_contains($html, 'name="replaces_agent_id" required')
    && str_contains($html, '&lt;script&gt;old&lt;/script&gt;') && !str_contains($html, '<script>old</script>'),
    'the proposal form starts with a blank OLD choice and escapes computer names');
bd_workspace_check(bd_test_button_confirms($html, 'replacement_propose', 'Record replacement'), 'the button alone confirms the record of a replacement');
foreach (['proposed' => 'replacement_install', 'prepared' => 'replacement_install', 'job_created' => 'replacement_finalize'] as $state => $action) {
    $model = $replacementModel; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32), 'state' => $state, 'from_agent_id' => 11];
    $html = $render($model, $replacementContext);
    $corrects = $action === 'replacement_install';   // until its installation has started
    bd_workspace_check(substr_count($html, 'method="post"') === ($corrects ? 2 : 1) && str_contains($html, 'name="action" value="' . $action . '"')
        && str_contains($html, 'name="step_ref" value="' . str_repeat('6', 32) . '"') && str_contains($html, 'replacement_propose') === $corrects,
        'a ' . $state . ' step offers exactly its next named action' . ($corrects ? ' and its correction' : ''));
    if ($action === 'replacement_install') {
        bd_workspace_check(bd_test_button_confirms($html, $action, 'Install replacement on NEW-PC'), 'the button alone confirms the installation of a ' . $state . ' step');
    }
}
$model = $replacementModel; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32), 'state' => 'proposed', 'from_agent_id' => 11];
$html = $render($model, ['may_request' => false] + $replacementContext);
bd_workspace_check(str_contains($html, 'Replacement recorded. Not installed yet.') && !str_contains($html, 'method="post"'), 'a computer that cannot be installed now offers no installation of a recorded step');
foreach (['completed' => 0, 'withdrawn' => 1] as $state => $forms) {
    $model = $replacementModel; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32), 'state' => $state, 'from_agent_id' => 11];
    $html = $render($model, $replacementContext);
    bd_workspace_check(substr_count($html, 'method="post"') === $forms && substr_count($html, 'replacement_propose') === $forms,
        'a ' . $state . ' step offers ' . ($forms ? 'only to record it again' : 'no action'));
}
$model = $replacementModel; $model['installationReplacement']['enabled'] = false; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32),
    'state' => 'proposed', 'from_agent_id' => 11];
bd_workspace_check(!str_contains($render($model, $replacementContext), 'replacement_install'), 'replacement admission off: no INSTALL form for a recorded step');
$model['installationReplacement']['step'] = null;
bd_workspace_check($render($model, $replacementContext) === '', 'replacement admission off and no step: no section at all');
$replacementContext['current_package_name'] = '<b>AV</b>';
$replacementContext['standard_package'] = ['package_ref' => 'pkg_' . str_repeat('c', 32), 'why' => 'recorded'];
$html = $render($replacementModel, $replacementContext);
bd_workspace_check(str_contains($html, '<strong>&lt;b&gt;AV&lt;/b&gt;</strong> (standard)') && preg_match('/<input[^>]*name="package_ref"[^>]*checked/', $html) === 1
    && substr_count($html, ' checked') === 1, 'replacement preselects and escapes the current package');
$installContext = ['deployment' => null, 'provider_endpoint' => null, 'eligibility' => ['ok' => true], 'may_request' => true,
    'packages' => [['name' => 'Manual', 'package_ref' => 'manual'] + $packageFacts, ['name' => '<b>AV</b>', 'package_ref' => 'current'] + $packageFacts],
    'standard_package' => ['package_ref' => 'current', 'why' => 'recorded']];
$installPage = static function (string $os, array $agent = ['display_name' => 'Desk'], int $client = 0) use ($installContext): string {
    ob_start();
    bd_customer_install_render(['clientId' => $client, 'installationContext' => $installContext, 'installationAgent' => ['os_name' => $os] + $agent,
        'installationReview' => 'review', 'client' => ['name' => 'Harbor']]);
    return (string)ob_get_clean();
};
$serverNotice = '<strong>This is a Windows server.</strong> Installing on a server from Milepost has not been tested yet. Do not install on a domain controller.';
$html = $installPage('Microsoft Windows Server 2022 Standard');
bd_workspace_check(str_contains($html, $serverNotice) && bd_test_button_confirms($html, 'install_computer', 'Install on Desk'),
    'a Windows server that can be installed says what was never tested, and its button works the same');
$html = $installPage('Microsoft Windows 11 Pro');
bd_workspace_check(!str_contains($html, 'Windows server') && bd_test_button_confirms($html, 'install_computer', 'Install on Desk'),
    'Windows 11 gets no server notice, and the button alone confirms');
$html = $installPage('Windows');
bd_workspace_check(substr_count($html, ' checked') === 1 && preg_match('/value="current"[^>]* checked/', $html) === 1
    && str_contains($html, '<strong>&lt;b&gt;AV&lt;/b&gt;</strong> (standard)') && substr_count($html, '(standard)') === 1, 'install review preselects only the exact escaped standard package');
// The same synthetic pages for the browser test (bitdefender_saved_view_browser_test.mjs). "fresh" is what a new check brings.
if (in_array('--html', $argv, true)) {
    $edr = ['name' => 'With EDR', 'package_ref' => 'pkg_' . str_repeat('d', 32), 'modules' => ['edr_sensor' => 'enabled'] + $package['modules']] + $package;
    $products = static fn(array $packages): array => $tab('products', ['packages' => $answer($packages), 'deployEnabled' => true], 21);
    $clients = [...$tab('setup')['clients'], ['id' => 22, 'name' => 'Lakeside', 'suite_customer_id' => null]];
    $all = static fn(array $clients): array => $tab('setup', ['companies' => $bound, 'clients' => $clients]);
    $created = ['creations' => $answer([$op('company', 'unknown')])];
    $till = ['display_name' => 'till-4'] + $pc;   // the same computer as in the list of bitdefender_saved_view_test.php
    $new = ['companies' => $answer(['companies' => [$company('e', '')['company_ref'] => $company('e', 'Fresh Co')], 'bindings' => [], 'assigned' => []])];
    echo json_encode([
        'products' => ['page' => $show($products([$package, $edr])), 'fresh' => $part($products([$package, $edr, ['name' => 'Third'] + $edr]))],
        'setup' => ['page' => $show($setup($created)), 'fresh' => $part($setup($new + $created))],
        'clients' => ['page' => $show($all($clients)), 'fresh' => $part($all([...$clients, ['id' => 23, 'name' => 'Meadow', 'suite_customer_id' => null]]))],
        'computer' => ['page' => $show(['installNotice' => ['err', 'Nothing was installed.'], 'computer' => $till] + $chosen), 'review' => $installPage('Windows 11', $till, 21)],
    ], JSON_THROW_ON_ERROR);
    exit;
}
echo "BITDEFENDER WORKSPACE TESTS PASSED ($passed checks)\n";
