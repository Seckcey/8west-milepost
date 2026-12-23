<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_workspace.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_view.php';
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
bd_workspace_check(count(mp_bd_workspace_client_endpoints($projection, 21)) === 1, 'selected client excludes the other client');
bd_workspace_check(mp_bd_workspace_client_endpoints($projection, 99) === [], 'unknown client never receives another client evidence');
bd_workspace_check(count(mp_bd_workspace_client_endpoints($projection, 0)) === 2, 'all-clients view preserves both reports');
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
bd_workspace_check(array_keys(MP_BD_WORKSPACE_TABS) === ['computers', 'products', 'deployments', 'billing']
    && array_values(MP_BD_WORKSPACE_TABS) === ['Computers', 'Packages', 'Install history', 'Licenses'], 'the four tab keys are the ones other pages link to, and the list comes first');
bd_workspace_check(mp_bd_workspace_query(['tab' => 'billing', 'client_id' => '21'])['client_id'] === 21, 'canonical client selection');
foreach ([['tenant_id' => '8'], ['client_id' => ['21']], ['client_id' => '-1'], ['client_id' => '01'], ['tab' => ['billing']], ['tab' => 'https://bad.example']] as $invalid) {
    bd_workspace_check(mp_bd_workspace_query($invalid) === null, 'invalid or tenant-supplied route rejected');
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

// Exercise the real view with hostile labels and a selected client: account totals must not be
// rendered as that client's usage, and no checkbox/GET request can create a provider mutation.
if (!function_exists('e')) { function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); } }
require_once __DIR__ . '/page_head_standin.php';
eval(tabs_source());   // the row of tabs, exactly as lib/render.php prints it
$model = ['user' => ['role' => 'admin'], 'query' => ['tab' => 'billing'], 'clientId' => 21, 'client' => ['name' => '<script>bad</script>'],
    'clients' => [['id' => 21, 'name' => '<script>bad</script>']], 'clientNames' => [], 'summary' => $summary,
    'connected' => true, 'visibleAgents' => [], 'visibleEndpoints' => [], 'ledgerAvailable' => true,
    'agentLimitReached' => false, 'deployEnabled' => false, 'packages' => null, 'deployments' => null];
ob_start(); mp_bd_workspace_render($model); $html = (string)ob_get_clean();
bd_workspace_check(str_contains($html, '&lt;script&gt;bad&lt;/script&gt;') && !str_contains($html, '<script>bad</script>'), 'client labels cannot inject markup');
bd_workspace_check(str_contains($html, 'Client-level license usage is not connected yet.') && !str_contains($html, 'Reported license slots used'), 'selected client never inherits account license counts');
bd_workspace_check(!str_contains($html, 'method="post"'), 'the initial workspace has no commercial or deployment mutation');
foreach ([[['clientBound' => true], true], [['clientBound' => null], true], [['clientBound' => false], false],
    [[], false], [['deployEnabled' => false, 'clientBound' => true], false]] as [$options, $failed]) {
    $products = $options + ['query' => ['tab' => 'products'], 'deployEnabled' => true] + $model;
    ob_start(); mp_bd_workspace_render($products); $packagesHtml = (string)ob_get_clean();
    bd_workspace_check(str_contains($packagesHtml, 'Client packages could not be read just now.') === $failed
        && str_contains($packagesHtml, 'Client installation packages are not connected yet.') === !$failed,
        'an unknown or confirmed link is distinct from a missing link or disabled deployment');
    if ($failed) bd_workspace_check(str_contains($packagesHtml, 'href="bitdefender.php?tab=products&amp;client_id=21">Try again.</a>'),
        'retry stays on this client’s Packages tab');
}
$overviewModel = $model;
$overviewModel['customerInventory'] = true;
$overviewModel['visibleAgents'] = [['id' => 11]];
$overviewModel['client']['id'] = 21;
$overviewModel['visibleEndpoints'] = [
    ['detail_state' => 'complete', 'license_state' => 'active', 'mapping_state' => 'linked', 'protection_state' => 'agent_current'],
    ['detail_state' => 'stale', 'license_state' => 'active', 'mapping_state' => 'needs_review', 'protection_state' => 'unknown'],
];
$overview = mp_bd_workspace_client_overview($overviewModel);
bd_workspace_check($overview['reported'] === 2 && $overview['active_licenses'] === 1 && $overview['needs_review'] === 1, 'client overview counts only complete active license evidence');
bd_workspace_check($overview['without_report'] === 1, 'provider totals alone do not cover a managed computer');
$overviewModel['visibleEndpoints'][0]['milepost_linked'] = true;
$overviewModel['visibleEndpoints'][0]['milepost_agent_id'] = 11;
bd_workspace_check(mp_bd_workspace_client_overview($overviewModel)['without_report'] === 0, 'an explicit link covers the matching managed computer');
$overviewModel['visibleEndpoints'][0]['milepost_agent_id'] = 12;
bd_workspace_check(mp_bd_workspace_client_overview($overviewModel)['without_report'] === 1, 'a link to another computer does not cover this one');
$overviewModel['visibleEndpoints'] = [];
bd_workspace_check(mp_bd_workspace_client_overview($overviewModel)['without_report'] === 1, 'empty provider inventory exposes missing evidence instead of reassuring zero');
ob_start(); mp_bd_workspace_render($overviewModel); $html = (string)ob_get_clean();
bd_workspace_check(str_contains($html, '1 managed computer has no linked provider report. Protection is unknown;'), 'missing provider evidence has an actionable warning in the actual client overview');
bd_workspace_check(!str_contains($html, '>Map clients to Bitdefender<'), 'selected client does not offer a primary action that silently returns to all clients');
$overviewModel['visibleEndpoints'] = null;
bd_workspace_check(mp_bd_workspace_client_overview($overviewModel)['without_report'] === null, 'unavailable provider inventory does not invent a link count');
$overviewModel['summary']['last_source_mode'] = 'mock';
bd_workspace_check(mp_bd_workspace_client_overview($overviewModel)['reported'] === null, 'mock provider data cannot become client protection evidence');
$overviewModel['summary']['last_source_mode'] = 'live';
$overviewModel['customerInventory'] = false;
bd_workspace_check(mp_bd_workspace_client_overview($overviewModel)['reported'] === null, 'account catalogue cannot become selected client evidence');
$directoryModel = $model;
$directoryModel['query'] = ['tab' => 'computers']; $directoryModel['clientId'] = 0;
$directoryModel['client'] = null; $directoryModel['customerVisible'] = true;
$directoryModel['visibleAgents'] = [['id' => 11, 'client_id' => 21, 'display_name' => '',
    'hostname' => 'Customer computer', 'os_name' => 'Windows 11', 'agent_version' => '1.25.2']];
ob_start(); mp_bd_workspace_render($directoryModel); $html = (string)ob_get_clean();
bd_workspace_check(str_contains($html, 'Not checked yet') && str_contains($html, 'data-bd-client="21" data-bd-agent="11"')
    && str_contains($html, 'Checking…') && !str_contains($html, 'Not linked'), 'absence from account inventory cannot claim a customer computer is unlinked');
bd_workspace_check(str_contains($html, 'client_id=21&amp;agent_id=11#client-installation') && str_contains($html, 'Open client report'), 'all-clients computer routes to its own customer evidence before installation');
$directoryModel['visibleEndpoints'] = [['milepost_linked' => true, 'milepost_agent_id' => 11,
    'endpoint_ref' => $refA, 'protection_state' => 'agent_current', 'detail_state' => 'stale']];
ob_start(); mp_bd_workspace_render($directoryModel); $html = (string)ob_get_clean();
bd_workspace_check(str_contains($html, 'data-bd-state="pending"') && !str_contains($html, 'Security software current') && !str_contains($html, 'tag-st-resolved">Protected'), 'computer table cannot relabel stale details as current protection');

/* ── The landing list: one protection state per managed computer ─────────────────────────────── */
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
bd_workspace_check($key(null, ['report' => ['state' => 'unavailable']]) === 'unknown' && $key(null, []) === 'unknown', 'reports not read: Cannot tell');
bd_workspace_check($key(null, ['report' => ['state' => 'no_client']]) === 'unknown', 'a computer with no client has no report');
foreach ([null, $row, $detail('complete', 'agent_current')] as $any) {
    bd_workspace_check($key($any, ['report' => ['state' => 'mock']]) === 'unknown', 'test data cannot establish coverage');
}
bd_workspace_check(array_keys(MP_BD_STATE_TAGS) == array_keys(array_flip(['protected', 'look', 'unprotected', 'unknown']))
    && array_keys(MP_BD_COMPUTER_STATES) === ['unprotected', 'look', 'protected', 'unknown']
    && count(array_keys(MP_BD_STATE_TAGS, 'tag-st-resolved', true)) === 1 && MP_BD_STATE_TAGS['protected'] === 'tag-st-resolved', 'every state has a tag and only Protected is green');

$pc = static fn(int $id, string $name, string $os = 'Windows 11', int $client = 21, string $caps = '["bitdefender_install"]'): array => ['id' => $id, 'client_id' => $client, 'tenant_id' => 7, 'is_archived' => 0,
    'display_name' => '', 'hostname' => $name, 'os_name' => $os, 'agent_version' => '1.25.2', 'capabilities_json' => $caps];
$ref = static fn(string $c): string => 'ep_' . str_repeat($c, 32);
$listModel = ['reportState' => 'ok', 'user' => ['role' => 'tech'], 'query' => ['tab' => 'computers'], 'clientId' => 0, 'client' => null, 'clients' => [['id' => 21, 'name' => 'Harbor <b>Dental</b>']],
    'clientNames' => [21 => 'Harbor <b>Dental</b>'], 'summary' => $liveSummary, 'now' => $at, 'connected' => true, 'ledgerAvailable' => true,
    'agentLimitReached' => false, 'deployEnabled' => false, 'packages' => null, 'deployments' => null,
    'visibleAgents' => [$pc(1, 'ZED-PROTECTED'), $pc(2, 'ALPHA-PROTECTED'), $pc(3, 'OUT-OF-DATE'), $pc(4, 'NO-REPORT'), $pc(5, 'MAC-NO-REPORT', 'macOS 15'),
        $pc(6, '<script>x</script>'), $pc(7, 'OLD-AGENT', 'Windows 10', 21, '[]')],
    'visibleEndpoints' => [
        ['milepost_linked' => true, 'milepost_agent_id' => 1, 'endpoint_ref' => $ref('1'), 'protection_state' => 'agent_current', 'detail_state' => 'complete', 'product_outdated' => false, 'observed_at' => gmdate('c', $at - 720)],
        ['milepost_linked' => true, 'milepost_agent_id' => 2, 'endpoint_ref' => $ref('2'), 'protection_state' => 'agent_current', 'detail_state' => 'complete', 'product_outdated' => false, 'observed_at' => gmdate('c', $at - 720)],
        ['milepost_linked' => true, 'milepost_agent_id' => 3, 'endpoint_ref' => $ref('3'), 'protection_state' => 'stale', 'detail_state' => 'stale', 'product_outdated' => false, 'observed_at' => gmdate('c', $at - 400000)],
        ['milepost_linked' => false, 'milepost_agent_id' => null, 'endpoint_ref' => $ref('9'), 'name' => 'Loose <i>one</i>', 'mapping_state' => 'unlinked'],
    ]];
// The all-clients responses and the inline client page use the same assembler.
$assemble = static function (array $model): array {
    $report = ['state' => $model['reportState'], 'endpoints' => $model['visibleEndpoints'] ?? []];
    $local = ['client_id' => 21, 'agents' => $model['visibleAgents'], 'links' => [], 'evidence' => $model['evidence'] ?? []];
    return mp_bd_protection_client($local, $report, $model['account'] ?? null, 7, $model['now'])['computers'];
};
$show = static function (array $model) use ($assemble): string {
    if (isset($model['reportState'])) $model['protection'] = $assemble($model);
    ob_start(); mp_bd_workspace_render($model); return str_replace("\r\n", "\n", (string)ob_get_clean()); };
$html = $show($listModel);
$tile = static function (string $html, string $state): string {
    return preg_match('/<div class="mp-stat" data-bd-state-tile="' . $state . '">.*?<span class="mp-stat-val">(\d+)/s', $html, $m) === 1 ? $m[1] : '';
};
bd_workspace_check($tile($html, 'protected') === '2' && $tile($html, 'look') === '1' && $tile($html, 'unprotected') === '4' && $tile($html, 'unknown') === '0', 'the four tiles count each managed computer once');
bd_workspace_check(str_contains($html, 'of 7 checked</small>') && str_contains($html, '<progress class="bd-meter" max="7" value="2"'), 'Protected is shown out of every computer in view');
bd_workspace_check(substr_count($html, 'Protected means Bitdefender reports its software is current. It does not prove a computer is free of threats.') === 1, 'the one caution is said once');
bd_workspace_check(preg_match_all('/<tr data-bd-computer-row data-bd-state="([a-z]+)"/', $html, $m) === 7
    && $m[1] === ['unprotected', 'unprotected', 'unprotected', 'unprotected', 'look', 'protected', 'protected'], 'one row a computer, the ones that need work first');
bd_workspace_check(strpos($html, '>ALPHA-PROTECTED<') < strpos($html, '>ZED-PROTECTED<'), 'and by name inside a state');
$avRows = $show($listModel + ['evidence' => [
    4 => ['software_at' => gmdate('c', $at), 'software' => ['Sophos Endpoint Agent']],
    5 => ['software_at' => gmdate('c', $at - 15 * 86400), 'software' => []],
    7 => ['software_at' => gmdate('c', $at), 'software' => ['Sample editor']],
]]);
bd_workspace_check(str_contains($avRows, 'data-bd-no-av>1 with no antivirus seen</span>')
    && substr_count($avRows, '>No antivirus seen</strong>') === 1
    && preg_match('/<tr data-bd-computer-row [^>]*data-bd-agent="7"/', $avRows) === 1
    && strpos($avRows, 'data-bd-agent="7"') < strpos($avRows, 'data-bd-agent="6"')
    && strpos($avRows, 'data-bd-agent="7"') < strpos($avRows, 'data-bd-agent="5"')
    && strpos($avRows, 'data-bd-agent="7"') < strpos($avRows, 'data-bd-agent="4"'),
    'only a current negative finding is highlighted, counted and placed first');
bd_workspace_check(str_contains($html, 'data-bd-state-filter="unprotected" aria-pressed="false">No managed Bitdefender <small>4</small>')
    && str_contains($html, 'data-bd-state-filter="all" aria-pressed="true">All <small>7</small>') && !str_contains($html, 'data-bd-state-filter="unknown"'),
    'the filter opens on All and offers no empty Cannot tell once complete');
bd_workspace_check(str_contains($html, '<div class="bd-computer-tools" data-bd-computer-tools hidden>'), 'the filter and search stay hidden until the script can run them');
bd_workspace_check(substr_count($html, '>Install protection</a>') === 2 && substr_count($html, 'Milepost installs Bitdefender on Windows only.') === 1
    && substr_count($html, '>Update Milepost agent</a>') === 1 && substr_count($html, '>Review protection</a>') === 3, 'each row has the next step its computer can take');
bd_workspace_check(preg_match('/href="bitdefender\.php\?tab=computers&amp;client_id=21&amp;agent_id=4#client-installation">Install protection</', $html) === 1, 'Install protection opens the review step for that one computer');
bd_workspace_check(!str_contains($html, 'method="post"') && !str_contains($html, '<form method="post"'), 'the list itself changes nothing: no form posts from it');
bd_workspace_check(str_contains($html, '&lt;script&gt;x&lt;/script&gt;') && !str_contains($html, '<script>x</script>') && !str_contains($html, 'Harbor <b>Dental</b>')
    && !str_contains($html, 'Loose <i>one</i>'), 'computer, client and provider names are escaped in cells and in the search text');
bd_workspace_check(str_contains($html, '<span class="tag tag-st-resolved">Protected</span>') && str_contains($html, '<span class="tag tag-st-acked">Needs a look</span><small>Bitdefender has this computer, but its details could not be read (Jan 10).</small>')
    && str_contains($html, '<span class="tag">No managed Bitdefender</span><small>This client&#039;s Bitdefender report (checked 08:00 UTC) does not list this computer.</small>')
    && !str_contains($html, 'tag-st-open'), 'a state is a tag with its reason under it, with no urgent warning for missing software lists');
bd_workspace_check(str_contains($html, '<details class="bd-unlinked" id="provider-unlinked">') && str_contains($html, '1 computer in Bitdefender is not linked to a computer in Milepost.')
    && !str_contains($html, '<details class="bd-unlinked" id="provider-unlinked" open'), 'unlinked provider computers are a closed callout with a count, one click from their table');
bd_workspace_check(strpos($html, 'aria-current="page">Computers</a>') !== false && strpos($html, '>Computers</a>') < strpos($html, '>Packages</a>'), 'Computers is the first tab and the current one');
bd_workspace_check(str_contains($html, '<nav class="seg mp-tabs" aria-label="Protection sections"><a class="seg-btn is-on" href="bitdefender.php?tab=computers&amp;client_id=0" data-tab="computers" aria-current="page">Computers</a>')
    && str_contains($html, '<a class="seg-btn" href="security.php">Detailed reports</a></nav>') && substr_count($html, 'aria-current="page"') === 1
    && !str_contains($html, 'class="bd-tabs"'), 'the four parts and the detailed reports are the shared row of tabs, Computers marked once');
bd_workspace_check(substr_count($html, 'href="security.php"') === 1 && !str_contains($html, 'Detailed protection reports')
    && str_contains($html, '<div class="bd-section-head"><h2 id="client-computers">Computers</h2></div>'), 'the detailed reports are reached by their tab alone, not also by a link beside the list');
$rowFor = static function (array $model) use ($show): string { return preg_match('~<nav class="seg mp-tabs"[^>]*>.*?</nav>~s', $show($model), $m) === 1 ? $m[0] : ''; };
$clientRow = $rowFor(['clientId' => 21, 'client' => ['id' => 21, 'name' => 'Harbor Dental'], 'query' => ['tab' => 'deployments']] + $listModel);
bd_workspace_check(substr_count($clientRow, 'client_id=21') === 4 && str_contains($clientRow, '<a class="seg-btn is-on" href="bitdefender.php?tab=deployments&amp;client_id=21" data-tab="deployments" aria-current="page">Install history</a>'),
    'for one client every part keeps that client, and the part showing is the one marked');
bd_workspace_check($rowFor(['user' => ['role' => 'viewer']] + $listModel) === '' && $rowFor(array_diff_key($listModel, ['user' => true])) === '',
    'a reader the rail would not show Protection to is offered no row');
// For one client the route hands the view the client's crumb and row (client_dashboard_lead()): they lead the
// page, above Protection's own head and its own row. For all clients there is none.
$lead = '<div class="client-lead no-print"><nav class="mp-crumbs" aria-label="Breadcrumb"></nav><nav class="seg mp-tabs" aria-label="Harbor Dental">the client row</nav></div>';
$oneClient = ['clientId' => 21, 'client' => ['id' => 21, 'name' => 'Harbor Dental'], 'query' => ['tab' => 'deployments']] + $listModel;
$ledHtml = $show(['clientLead' => $lead] + $oneClient);
bd_workspace_check(substr_count($ledHtml, $lead) === 1 && strpos($ledHtml, $lead) < strpos($ledHtml, '<div class="bd-heading">')
    && strpos($ledHtml, '<div class="bd-heading">') < strpos($ledHtml, 'aria-label="Protection sections"'),
    'one client\'s crumb and row lead the page, above Protection\'s head and its own row');
bd_workspace_check(!str_contains($show($oneClient), 'client-lead') && !str_contains($show(['clientLead' => ['not', 'markup']] + $oneClient), 'client-lead')
    && !str_contains($ledHtml, '>Open client</a>') && str_contains($ledHtml, '<p class="bd-scope">Viewing Harbor Dental</p>'),
    'without a lead nothing is printed in its place, and the view has no Open client link of its own: the crumb leads to the client');
bd_workspace_check(str_contains($html, 'assets/css/bitdefender.css?v=13') && str_contains($html, 'assets/js/bitdefender.js?v=7'), 'the changed stylesheet and script have new versions');

// A provider computer with no link, or with links that disagree, that carries a managed computer's name.
bd_workspace_check($key(null, ['possible_match' => true] + $ok) === 'look'
    && $verdict(null, ['possible_match' => true] + $ok)['why'] === "Not linked: a computer in this client's Bitdefender has this name. Check before installing.",
    'an unlinked provider computer with this name: a look, not Not protected');
bd_workspace_check($key(null, ['possible_match' => true, 'report' => ['state' => 'unavailable']]) === 'unknown'
    && $key(null, ['possible_match' => true, 'report' => ['state' => 'no_client']]) === 'unknown'
    && $key(null, ['possible_match' => true, 'report' => ['state' => 'mock']]) === 'unknown', 'a name never outranks an unread report, missing client, or test data');
bd_workspace_check(mp_bd_workspace_match_names('NO-REPORT.harbor.example', ' No-Report ', '') === ['no-report.harbor.example', 'no-report'] && mp_bd_workspace_match_names('', '  ') === [], 'names are compared lower-cased, whole and by host part');
$named = $listModel;
$named['visibleEndpoints'][] = ['milepost_linked' => false, 'milepost_agent_id' => null, 'endpoint_ref' => $ref('8'), 'name' => 'no-report', 'fqdn' => 'no-report.harbor.example', 'mapping_state' => 'unlinked'];
$named['visibleEndpoints'][] = ['milepost_linked' => false, 'milepost_agent_id' => null, 'endpoint_ref' => $ref('7'), 'name' => 'Mac-No-Report.harbor.example', 'mapping_state' => 'needs_review'];
$html = $show($named);
bd_workspace_check($tile($html, 'unprotected') === '2' && $tile($html, 'look') === '3' && $tile($html, 'protected') === '2', 'two computers that an unlinked provider computer could be are counted as a look');
bd_workspace_check(substr_count($html, '<span class="tag tag-st-acked">Needs a look</span><small>Not linked: a computer in this client&#039;s Bitdefender has this name. Check before installing.</small>') === 2
    && substr_count($html, '>Install protection</a>') === 1 && str_contains($html, 'agent.php?id=4&amp;tab=actions#bitdefender-deploy">Review protection</a>')
    && preg_match('/agent_id=4#client-installation">Install protection</', $html) === 0, 'they are asked for a check, and Install protection is not offered on them');
bd_workspace_check(substr_count($html, 'Not linked</td>') + substr_count($html, 'Two links disagree. Review needed</td>') === 3, 'the name never becomes a link: all three provider computers stay in the unlinked box');
$linkedName = $listModel;
$linkedName['visibleEndpoints'][0]['name'] = 'NO-REPORT';
bd_workspace_check($tile($show($linkedName), 'unprotected') === '4', 'a provider computer that is linked elsewhere is not a possible match');

// A name in another company's account report never leaks into the selected company.
$plainClient = $listModel; $plainClient['clientId'] = 21; $plainClient['client'] = ['id' => 21, 'name' => 'Harbor Dental'];
$plainClient['visibleEndpoints'] = array_slice($listModel['visibleEndpoints'], 0, 3);
$html = $show($plainClient);
bd_workspace_check($tile($html, 'unprotected') === '4' && substr_count($html, '>Install protection</a>') === 2, 'one client with a readable report and no matching names');
$plainClient['account'] = [
    ['milepost_linked' => false, 'milepost_agent_id' => null, 'endpoint_ref' => $ref('8'), 'name' => 'NO-REPORT', 'fqdn' => 'no-report.other.example', 'mapping_state' => 'unlinked'],
    ['milepost_linked' => false, 'milepost_agent_id' => null, 'endpoint_ref' => $ref('6'), 'name' => 'Somebody <u>else</u>', 'mapping_state' => 'needs_review'],
];
$html = $show($plainClient);
bd_workspace_check($tile($html, 'unprotected') === '4' && !str_contains($html, 'no-report.other.example') && !str_contains($html, 'Somebody') && !str_contains($html, 'id="provider-unlinked"'), 'account names neither change nor appear in a connected client report');
$plainClient['visibleEndpoints'][] = $plainClient['account'][0];
$html = $show($plainClient);
bd_workspace_check($tile($html, 'unprotected') === '3' && $tile($html, 'look') === '2' && substr_count($html, '>Install protection</a>') === 1
    && str_contains($html, 'agent.php?id=4&amp;tab=actions#bitdefender-deploy">Review protection</a>') && !str_contains($html, 'agent_id=4#client-installation')
    && str_contains($html, 'Not linked: a computer in this client&#039;s Bitdefender has this name. Check before installing.'), 'a name in the client report asks for a check and withdraws Install protection');
$plainClient['visibleEndpoints'][3]['milepost_linked'] = true;
$plainClient['visibleEndpoints'][3]['milepost_agent_id'] = 6;
bd_workspace_check($tile($show($plainClient), 'unprotected') === '3' && !str_contains($show($plainClient), 'Not linked: a computer'), 'a computer linked elsewhere is never a possible match');
$pageSource = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../public/bitdefender.php'));
bd_workspace_check(str_contains($pageSource, 'mp_bd_protection_client(') && str_contains($pageSource, 'mp_bd_protection_from_read(')
    && str_contains($pageSource, "'protection'"), 'the selected client passes its existing read through the shared assembler');
// With one client's computers only, the projection reads a computer linked to another client as unlinked;
// against every computer it does not. The assembler excludes claims outside its selection from name matches.
$twoClients = [['id' => 11, 'tenant_id' => 7, 'client_id' => 21, 'is_archived' => 0], ['id' => 12, 'tenant_id' => 7, 'client_id' => 22, 'is_archived' => 0]];
$oneLink = [['agent_id' => 12, 'endpoint_ref' => $refB]];
bd_workspace_check(!mp_bd_workspace_links($endpoints, $oneLink, [$twoClients[0]], 7)[1]['milepost_linked'] && mp_bd_workspace_links($endpoints, $oneLink, $twoClients, 7)[1]['milepost_linked'],
    'another client\'s linked computer is unlinked only when its owner is left out of the list');

$oneClient = $listModel; $oneClient['clientId'] = 21; $oneClient['client'] = ['id' => 21, 'name' => 'Harbor Dental']; $oneClient['customerVisible'] = true; $oneClient['customerInventory'] = true;
$html = $show($oneClient);
bd_workspace_check($tile($html, 'unprotected') === '4' && $tile($html, 'unknown') === '0' && substr_count($html, '>Install protection</a>') === 2, 'one client with its own report loaded');
foreach ($assemble($listModel) as $id => $state) {
    $tag = '>' . e($state['label']) . '</span><small>' . e($state['why']) . '</small>';
    bd_workspace_check(str_contains($html, $tag) && $assemble($oneClient)[$id] === $state, 'inline verdict matches server result for ' . $id);
}
$oneClient['visibleEndpoints'] = null;
$oneClient['reportState'] = 'unavailable';
$html = $show($oneClient);
bd_workspace_check(str_contains($html, '<span class="bd-tile-note">7 not read</span>'), 'the tile explains the seven unread computers in the filter');
bd_workspace_check($tile($html, 'unknown') === '0' && str_contains($html, 'of 0 checked') && substr_count($html, '>Open client report</a>') === 7
    && !str_contains($html, '>Install protection</a>') && str_contains($html, 'just now (08:00 UTC). Try again.'), 'no account row fills in for a failed client report');

$old = $listModel; $old['reportState'] = 'not_connected';
$old['account'] = array_map(static fn(array $item): array => ['last_seen_at' => gmdate('c', $at - 31 * 86400)] + $item, $old['visibleEndpoints']);
$html = $show($old);
bd_workspace_check($tile($html, 'protected') === '0' && $tile($html, 'unknown') === '7' && str_contains($html, 'data-bd-state-filter="all" aria-pressed="true"'), 'an old account report protects nobody');
$mockModel = $listModel; $mockModel['summary']['last_source_mode'] = 'mock'; $mockModel['reportState'] = 'mock';
$html = $show($mockModel);
bd_workspace_check($tile($html, 'unknown') === '7' && $tile($html, 'protected') === '0' && $tile($html, 'unprotected') === '0' && !str_contains($html, '>Install protection</a>')
    && str_contains($html, 'test data, not a real report') && str_contains($html, 'data-bd-state-filter="all" aria-pressed="true"'), 'test data: every computer is Cannot tell, and nothing is offered as an install');
$unread = $listModel; $unread['visibleEndpoints'] = null; $unread['summary'] = null; $unread['connected'] = false; $unread['reportState'] = 'unavailable';
$html = $show($unread);
bd_workspace_check($tile($html, 'unknown') === '0' && substr_count($html, 'data-bd-state="unknown"') === 7 && str_contains($html, 'Milepost could not read this client&#039;s Bitdefender report just now (08:00 UTC). Try again.') && !str_contains($html, '>No managed Bitdefender</span><small>')
    && !str_contains($html, '>Install protection</a>') && substr_count($html, '>Open client report</a>') === 7, 'reports unread: Cannot tell, and a link to the client report');
$perClient = $listModel; $perClient['customerVisible'] = true; unset($perClient['reportState']);
$html = $show($perClient);
bd_workspace_check(array_sum(mp_bd_workspace_computer_list($perClient, [])['counts']) === 0
    && substr_count($html, '>Open client report</a>') === 7 && substr_count($html, 'Not checked yet') === 7
    && substr_count($html, 'data-bd-state="pending"') === 7 && !str_contains($html, 'of 0 checked') && !str_contains($html, '0 with no antivirus seen') && substr_count($html, '<span class="mp-stat-val">—</span>') === 4 && str_contains($html, 'data-bd-state-filter="unknown"')
    && !str_contains($html, '>Install protection</a>'), 'pending computers have no bucket and have a usable fallback without JavaScript');
$otherAv = $listModel;
$otherAv['evidence'][6] = ['software' => ['Sophos Endpoint Agent'], 'software_at' => gmdate('c', $at)];
$otherAv['evidence'][7] = ['software' => ['Sample editor'], 'software_at' => gmdate('c', $at)];
$html = $show($otherAv);
bd_workspace_check(strpos($html, '>OLD-AGENT<') < strpos($html, '>&lt;script&gt;x&lt;/script&gt;<') && str_contains($html, 'Other antivirus seen: Sophos Endpoint Agent'), 'no other antivirus sorts first within the bucket');
$none = $listModel; $none['visibleAgents'] = [];
$html = $show($none);
bd_workspace_check(str_contains($html, 'No managed computers in this view.') && !str_contains($html, 'data-bd-state-tile') && !str_contains($html, 'data-bd-computer-tools'), 'no computers: one plain sentence, no tiles of zeros');

$selected = $listModel; $selected['clientId'] = 21; $selected['client'] = ['id' => 21, 'name' => 'Harbor <b>Dental</b>'];
$html = $show($selected);
bd_workspace_check(!str_contains($html, 'class="bd-client-overview"') && str_contains($html, 'Company connection: <strong>') && str_contains($html, 'Computers for Harbor &lt;b&gt;Dental&lt;/b&gt;')
    && str_contains($html, 'Client provider evidence is unavailable.'), 'a selected client: the tiles lead, its connection and counts are one line, and an unverified report still says so');
$disconnected = ['reportState' => 'not_connected', 'visibleEndpoints' => null, 'evidence' => [
    4 => ['software' => ['Sample editor'], 'software_at' => gmdate('c', $at)],
]] + $selected;
bd_workspace_check(!str_contains($show($disconnected), 'refresh this page before judging protection')
    && str_contains($show($disconnected), 'software list (Jan 15)'), 'dated disconnected evidence needs no refresh warning');
$selected['query'] = ['tab' => 'billing'];
bd_workspace_check(str_contains($show($selected), 'class="bd-client-overview"'), 'the other tabs keep the client overview as it was');

$script = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../public/assets/js/bitdefender.js'));
foreach (['[data-bd-computer-tools]', '[data-bd-state-filter]', '[data-bd-computer-row]', '[data-bd-computer-search]', '[data-bd-computer-count]', '[data-bd-no-computers]', '[data-bd-state-tile]',
    '[data-bd-filter]', '[data-bd-modules]', '[data-bd-client-filters]', '[data-bd-client-row]'] as $hook) {
    bd_workspace_check(str_contains($script, $hook), 'the script still reads ' . $hook);
}
bd_workspace_check(str_contains($script, 'computerTools.hidden = false;') && !str_contains($script, 'innerHTML'), 'the script shows the tools only once it runs, and writes text, never markup');

// The actual replacement section: three named POST forms only, a blank OLD choice, no form while off.
if (!function_exists('csrf_token')) { function csrf_token(): string { return str_repeat('a', 64); } }
$replacementContext = ['may_request' => true, 'packages' => [['package_ref' => 'pkg_' . str_repeat('c', 32), 'name' => '<b>AV</b>']]];
$replacementModel = ['installationReview' => str_repeat('b', 48), 'installationReplacement' => ['enabled' => true, 'step' => null,
    'candidates' => [['agent_id' => 11, 'name' => '<script>old</script>']]]];
$render = static function (array $model, array $context): string { ob_start(); bd_customer_replacement_render($model, $context); return (string)ob_get_clean(); };
$html = $render($replacementModel, $replacementContext);
bd_workspace_check(substr_count($html, 'method="post"') === 1 && str_contains($html, 'name="action" value="replacement_propose"')
    && str_contains($html, '<option value="" selected>Choose the computer this one replaces</option>') && str_contains($html, 'name="replaces_agent_id" required')
    && str_contains($html, '&lt;script&gt;old&lt;/script&gt;') && !str_contains($html, '<script>old</script>'),
    'the proposal form starts with a blank OLD choice and escapes computer names');
foreach (['proposed' => 'replacement_install', 'prepared' => 'replacement_install', 'job_created' => 'replacement_finalize'] as $state => $action) {
    $model = $replacementModel; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32), 'state' => $state, 'from_agent_id' => 11];
    $html = $render($model, $replacementContext);
    bd_workspace_check(substr_count($html, 'method="post"') === 1 && str_contains($html, 'name="action" value="' . $action . '"')
        && str_contains($html, 'name="step_ref" value="' . str_repeat('6', 32) . '"') && !str_contains($html, 'replacement_propose'),
        'a ' . $state . ' step offers exactly its next named action');
}
foreach (['completed', 'withdrawn'] as $state) {
    $model = $replacementModel; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32), 'state' => $state, 'from_agent_id' => 11];
    bd_workspace_check(!str_contains($render($model, $replacementContext), 'method="post"'), 'a ' . $state . ' step offers no action');
}
$model = $replacementModel; $model['installationReplacement']['enabled'] = false; $model['installationReplacement']['step'] = ['step_ref' => str_repeat('6', 32),
    'state' => 'proposed', 'from_agent_id' => 11];
bd_workspace_check(!str_contains($render($model, $replacementContext), 'replacement_install'), 'replacement admission off: no INSTALL form for a recorded step');
$model['installationReplacement']['step'] = null;
bd_workspace_check($render($model, $replacementContext) === '', 'replacement admission off and no step: no section at all');
$replacementContext['current_package_name'] = '<b>AV</b>';
$html = $render($replacementModel, $replacementContext);
bd_workspace_check(str_contains($html, '(current package for this client)') && preg_match('/<input[^>]*name="package_ref"[^>]*checked/', $html) === 1
    && str_contains($html, '&lt;b&gt;AV&lt;/b&gt;'), 'replacement preselects and escapes the current package');
$packageFacts = ['modules' => array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'unknown'), 'warnings' => [], 'removes_competitors' => 'no'];
$installContext = ['deployment' => null, 'provider_endpoint' => null, 'eligibility' => ['ok' => true], 'may_request' => true,
    'packages' => [['name' => 'Manual', 'package_ref' => 'manual'] + $packageFacts, ['name' => '<b>AV</b>', 'package_ref' => 'current'] + $packageFacts],
    'current_package_name' => '<b>AV</b>'];
ob_start();
bd_customer_install_render(['installationContext' => $installContext, 'installationAgent' => ['display_name' => 'Desk', 'os_name' => 'Windows'],
    'installationReview' => 'review', 'client' => ['name' => 'Harbor']]);
$html = ob_get_clean();
bd_workspace_check(substr_count($html, ' checked') === 1 && preg_match('/value="current"[^>]* checked/', $html) === 1
    && str_contains($html, '(current package for this client)') && str_contains($html, '&lt;b&gt;AV&lt;/b&gt;'), 'install review preselects only the exact escaped current package');
$installPage = static function (string $os) use ($installContext): string {
    ob_start();
    bd_customer_install_render(['installationContext' => $installContext, 'installationAgent' => ['display_name' => 'Desk', 'os_name' => $os],
        'installationReview' => 'review', 'client' => ['name' => 'Harbor']]);
    return (string)ob_get_clean();
};
$serverNotice = '<strong>This is a Windows server.</strong> Installing on a server from Milepost has not been tested yet. Do not install on a domain controller.';
$html = $installPage('Microsoft Windows Server 2022 Standard');
bd_workspace_check(str_contains($html, $serverNotice) && str_contains($html, 'Type <strong>INSTALL BITDEFENDER</strong>') && str_contains($html, 'Confirm installation'),
    'a Windows server that can be installed says what was never tested, and still asks for the typed phrase');
bd_workspace_check(!str_contains($installPage('Microsoft Windows 11 Pro'), 'Windows server'), 'Windows 11 gets no server notice');
$settingsModel = ['user' => ['role' => 'admin'], 'autoVisible' => true, 'edrChoice' => ['edr_mode' => 'off'], 'clientSubscription' => null,
    'autoRequests' => [['kind' => 'package', 'state' => 'done', 'reason_code' => 'verified', 'template_reason' => 'edr_off_license']]] + $selected;
$html = $show($settingsModel);
bd_workspace_check(str_contains($html, 'EDR for this client') && str_contains($html, 'EDR: Off') && str_contains($html, 'Save EDR choice')
    && str_contains($html, 'EDR is off for this client. An administrator chose this.') && !str_contains($html, 'Created without EDR:'),
    'adopting the existing fallback replaces its license notice in Protection');
$settingsModel['user'] = ['role' => 'tech'];
bd_workspace_check(!str_contains($show($settingsModel), 'Save EDR choice') && str_contains($show($settingsModel), 'An administrator can change this.'),
    'Protection renders the technician status without an EDR form');
echo "BITDEFENDER WORKSPACE TESTS PASSED ($passed checks)\n";
