<?php
declare(strict_types=1);

define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try {
    require_once __DIR__ . '/../lib/tenancy.php';
} catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_deploy_panel.php';
require_once __DIR__ . '/../lib/bitdefender_customer_install_view.php';
require_once __DIR__ . '/bitdefender_form_fixture.php';

function panel_check(bool $ok, string $name): void
{
    if (!$ok) throw new RuntimeException($name);
    echo "PASS  $name\n";
}

// The only table the gate needs is the active tenant registry. A connection to our
// gateway would be queued on this loopback socket, even if the caller swallowed an error.
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE tenants (id INTEGER PRIMARY KEY, slug TEXT, status TEXT)');
$pdo->exec("INSERT INTO tenants VALUES (7, 'north', 'active'), (8, 'south', 'active'), (9, 'north-old', 'suspended')");
$listener = stream_socket_server('tcp://127.0.0.1:0');
if ($listener === false) throw new RuntimeException('Could not open the test gateway listener.');
$gateway = [
    'enabled' => true, 'base_url' => 'https://' . stream_socket_get_name($listener, false),
    'key_id' => 'reader-test', 'hmac_secret' => str_repeat('r', 32), 'tenant_slugs' => ['north', 'north-old'],
    'deploy_enabled' => true, 'deploy_key_id' => 'deploy-test', 'deploy_hmac_secret' => str_repeat('d', 32),
    'timeout_seconds' => 1,
];
$CONFIG = ['tenancy' => ['mode' => 'pool']];
$gate = static fn(int $id, ?array $raw = null): bool =>
    tenant_scope($id, static fn(): bool => bd_deploy_panel_gate_open($pdo, $raw));
panel_check(!$gate(7), 'missing config closes the gate');
$CONFIG['security_gateway'] = $gateway;
panel_check($gate(7), 'the configured active tenant can load the panel');
panel_check(!$gate(7, []), 'explicitly missing deploy config closes the gate');
panel_check(!$gate(8, $gateway), 'a different active tenant is outside the allowlist');
panel_check(!$gate(9, $gateway) && !$gate(10, $gateway), 'inactive and unknown tenant slugs close the gate');
$read = [$listener];
$write = $except = null;
panel_check(stream_select($read, $write, $except, 0) === 0, 'no gate check contacted the gateway');
fclose($listener);

$agent = ['id' => '17', 'client_id' => '23', 'tenant_id' => 7, 'is_archived' => 0, 'os_name' => 'Windows 11',
    'agent_version' => '1.25.2', 'capabilities_json' => '["bitdefender_install"]', 'last_seen_at' => '2026-12-11 14:15:00'];
$local = ['client_id' => 23, 'agents' => [17 => $agent], 'links' => [],
    'receipt' => ['state' => 'succeeded', 'created_at' => '2026-10-01 01:00:00'],
    'evidence' => [17 => ['software' => ['Sophos Endpoint Agent'], 'software_at' => '2026-12-12 16:00:00']]];
$report = ['state' => 'ok', 'checked_at' => '2026-12-13T14:25:00Z', 'endpoints' => []];
$protection = mp_bd_protection_client($local, $report, null, 7)['computers'][17];
$csrf = 'token<&"';
$packageName = 'Desk <img src=x> & "AV"';
$context = [
    'protection' => $protection,
    'deployment' => null, 'history' => [], 'customer' => null, 'catalogue_error' => null,
    'eligibility' => ['ok' => true, 'reason' => ''], 'may_request' => true, 'may_review_client' => true,
    'match_choices' => [], 'may_confirm_match' => false,
    'packages' => [
        ['package_ref' => 'pkg_first', 'name' => $packageName, 'warnings' => ['removes_competing_software']],
        ['package_ref' => 'pkg_second', 'name' => 'Server AV', 'warnings' => ['edr_sensor_not_included']],
    ],
];
$tech = ['role' => 'tech'];
$render = static fn(array $overrides, ?int $clientId = 23): string =>
    bd_deploy_render_panel(array_replace($context, $overrides), $csrf, array_replace($agent, ['client_id' => $clientId]), null, $tech);
$noControls = static fn(string $html): bool => !str_contains($html, '<form')
    && !str_contains($html, 'pkg_first') && !str_contains($html, 'Server AV');
$formTarget = 'action="agent.php?id=17"';
$token = 'name="csrf" value="token&lt;&amp;&quot;"';

foreach ([$tech, ['role' => 'admin']] as $user) {
    foreach ([
        'closed' => bd_deploy_render_panel(null, $csrf, $agent, null, $user),
        'loaded' => bd_deploy_render_panel($context, $csrf, $agent, null, $user),
        'loading' => bd_deploy_render_panel_placeholder($agent, null, $user),
        'error' => bd_deploy_render_panel_error($user),
    ] as $state => $card) {
        $doc = new DOMDocument();
        $doc->loadHTML($card, LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new DOMXPath($doc);
        $links = $xpath->query('//a[@class="mp-help-link"]');
        panel_check($links->length === 1
            && str_contains($card, '<div class="card-head"><h3>Bitdefender protection</h3><a class="mp-help-link" target="_blank" rel="noopener" href="help.php#mp-bitdefender-install"')
            && $xpath->query('ancestor::form | ancestor::summary | ancestor::label | ancestor::button', $links->item(0))->length === 0,
            "$state card shows one installation guide outside controls for {$user['role']}");
    }
}
help_catalog_use_dir(__DIR__ . '/missing-help-catalog');
try {
    $withoutHelp = $render([]);
    panel_check(str_contains($withoutHelp, '<h3>Bitdefender protection</h3>') && !str_contains($withoutHelp, 'mp-help-link'),
        'the loaded card still renders without a catalog');
} finally {
    help_catalog_use_dir(null);
}
$html = bd_deploy_render_panel(null, $csrf, $agent, null, $tech);
panel_check(str_contains($html, 'Deployment is not available for this computer')
    && str_contains($html, 'href="bitdefender.php"') && $noControls($html), 'closed gate explains where to review the connection');
foreach (['already_protected', 'customer_evidence_unavailable', 'customer_company_not_linked', 'customer_gateway_unavailable', 'no_package_available'] as $reason) {
    $html = $render(['eligibility' => ['ok' => false, 'reason' => $reason]]);
    panel_check(str_contains($html, bd_deploy_reason_text($reason)) && $noControls($html), "$reason shows its reason without packages or a form");
}
// The license line is about this computer now. The record an installation once found can be one that staff called old later.
$mine = ['license_state' => 'active', 'detail_state' => 'complete', 'protection_state' => 'agent_current', 'observed_at' => '2026-12-13T14:25:00Z'];
$installed = ['provider_endpoint' => ['license_state' => 'expired', 'observed_at' => '2026-10-02T14:25:00Z'] + $mine,
    'deployment' => ['id' => 5, 'state' => 'succeeded', 'state_reason' => '', 'package_name' => 'Desk', 'created_at' => '2026-10-01 01:00:00']];
$license = static fn(array $overrides): string => preg_match('~Current computer license:\s*<b>([^<]*)</b>\.\s*Observed ([^<]*?)\.\s~', $render($overrides + $installed), $m) === 1 ? "$m[1], $m[2]" : '';
panel_check($license(['protection' => ['record' => $mine] + $protection]) === 'Active, Dec 13, 2026 14:25 UTC', "the card's license comes from this computer's own record");
panel_check($license([]) === 'Unavailable, Not reported', 'and from no other record when it has none');
$onPolicy = static fn(string $name): string => $render(['protection' => ['record' => ['security_agent' => ['product_version' => '8.test'], 'policy' => ['state' => 'applied', 'name' => $name]] + $mine] + $protection]);
panel_check(substr_count($onPolicy('Default policy'), e(MP_BD_PLAIN_POLICY_TEXT)) === 1, "the card warns about Bitdefender's plain policy");
panel_check(!str_contains($onPolicy('Example - MDR recommended (workstation)'), 'data-bd-plain-policy') && !str_contains($render([]), 'data-bd-plain-policy'), 'but not about our policy or an unknown one');
$renderInstallation = static function (array $overrides, ?int $clientId = 23, string $os = 'Windows') use ($agent, $context): string {
    ob_start();
    try {
        bd_customer_install_render(['clientId' => $clientId, 'client' => ['name' => 'Example client'],
            'installationAgent' => array_replace($agent, ['client_id' => $clientId, 'hostname' => 'TEST-PC', 'display_name' => '', 'os_name' => $os]),
            'installationContext' => array_replace($context, ['provider_endpoint' => null], $overrides)]);
        return (string)ob_get_contents();
    } finally {
        ob_end_clean();
    }
};
foreach ([
    'customer_company_not_linked' => ['This client is not linked to a Bitdefender company, or the link needs review. An admin links it in Protection.',
        'href="bitdefender.php?tab=setup&amp;client_id=23"'],
    'no_package_available' => ['Bitdefender has no installation package for this client yet. Create one in GravityZone or in Protection, then refresh.',
        'href="bitdefender.php?tab=products&amp;client_id=23"'],
    'customer_gateway_unavailable' => ['Milepost could not reach Bitdefender for this client right now. Try again shortly.', null],
    'customer_gateway_busy' => ['Milepost is already checking Bitdefender for this client. Try again in a minute.', null],
    'customer_gateway_slow' => ['Bitdefender took too long to answer for this client. Try again in a minute.', null],
] as $reason => [$text, $link]) {
    $blocked = ['eligibility' => ['ok' => false, 'reason' => $reason], 'may_request' => false, 'packages' => []];
    foreach ([$render($blocked), $renderInstallation($blocked)] as $html) {
        panel_check(str_contains($html, $text) && !str_contains($html, 'An admin or technician must') && $noControls($html),
            "$reason explains the refusal on the computer and in Protection");
        if ($link !== null) panel_check(str_contains($html, $link), "$reason links to the selected client's fix");
    }
    if ($link !== null) {
        $noAccess = $blocked + ['may_review_client' => false];
        foreach ([$render($noAccess), $renderInstallation($noAccess), $render($blocked, null), $renderInstallation($blocked, null)] as $html) {
            panel_check(str_contains($html, $text) && !str_contains($html, 'href="bitdefender.php?tab='),
                "$reason gives the explanation alone when the client destination is unavailable");
        }
    }
}
$html = $renderInstallation(['eligibility' => ['ok' => false, 'reason' => 'already_protected']], 23, 'Microsoft Windows Server 2022 Standard');
panel_check(str_contains($html, bd_deploy_reason_text('already_protected')) && !str_contains($html, 'This is a Windows server'),
    'a server that cannot be installed shows only the reason');
foreach (['capability_missing', 'agent_version_unsupported'] as $reason) {
    panel_check(str_contains(bd_deploy_reason_text($reason), $reason === 'capability_missing' ? 'needs agent 1.25.2 or newer' : 'is too old to install Bitdefender. It needs 1.25.2 or newer. Update it first.'), "$reason names the supported agent version");
}
panel_check(str_contains($renderInstallation(['may_request' => false]), 'An admin or technician must install Bitdefender on this computer.'),
    'Protection still explains the role needed for an otherwise available installation');
$html = $render(['catalogue_error' => 'unavailable']);
panel_check(str_contains($html, 'could not read the installation packages') && $noControls($html), 'catalogue failure explains the problem');
$html = $render(['may_request' => false]);
panel_check(str_contains($html, 'An admin or technician must confirm') && $noControls($html), 'a viewer cannot request installation');
panel_check(preg_match('~<section class="card" id="bitdefender-deploy">\s*<div data-bd-protection~', $html) === 1
    && str_contains($html, e($protection['label'])) && str_contains($html, e($protection['why']))
    && str_contains($html, e($protection['notes'][0])) && strpos($html, e($protection['why'])) < strpos($html, 'An admin or technician must confirm'),
    'the same verdict as the directory comes first, even without installation rights');
$blocked = $render(['customer' => ['client_id' => 23], 'protection' => mp_bd_protection_status(['report' => ['state' => 'mock']])]);
panel_check(str_contains($blocked, 'Can&#039;t tell') && !str_contains($blocked, '#client-installation') && $noControls($blocked),
    'an installation link requires a verdict that allows installation');
$hint = mp_bd_protection_status(['report' => $report, 'platform' => 'windows', 'possible_match' => true], strtotime($report['checked_at']));
$html = $render(['customer' => ['client_id' => 23], 'protection' => $hint]);
panel_check(str_contains($html, 'Check before installing.') && str_contains($html, '#client-installation">Install Bitdefender</a>'), 'a shared display name is a hint, not a dead end');
panel_check(!str_contains($render(['customer' => ['client_id' => 23], 'protection' => $hint, 'eligibility' => ['ok' => false, 'reason' => 'match_needs_answer']]), '#client-installation'),
    'a shared computer name needs an answer first');
$oldAgent = bd_deploy_render_panel(['customer' => ['client_id' => 23],
    'eligibility' => ['ok' => false, 'reason' => 'agent_version_unsupported']] + $context,
    $csrf, ['agent_version' => '1.24.0'] + $agent, null, $tech);
panel_check(str_contains($oldAgent, 'agent.php?id=17&amp;tab=details#agent-update">Update Milepost agent</a>')
    && !str_contains($oldAgent, '#client-installation') && $noControls($oldAgent), 'older agents go to the existing update action');
$html = $render(['customer' => ['client_id' => 23]]);
panel_check(!str_contains($html, '>No antivirus seen</strong>') && str_contains($html, 'Sophos Endpoint Agent'),
    'other antivirus is reported separately from a missing managed installation');
$bare = mp_bd_protection_status(['report' => $report, 'platform' => 'windows', 'software' => ['Sample editor'], 'software_at' => $report['checked_at']], strtotime($report['checked_at']));
panel_check(str_contains($render(['protection' => $bare]), '>No antivirus seen</strong>'),
    'a current list without antivirus gets the same explicit warning as the directory');
panel_check(str_contains($html, 'href="bitdefender.php?tab=computers&amp;client_id=23&amp;agent_id=17#client-installation"')
    && $noControls($html), 'a customer installation links to the right computer in Protection');

$html = $render([]);
$currentPanel = $render(['customer' => ['client_id' => 23], 'current_package_name' => $packageName]);
panel_check(!str_contains($currentPanel, e($packageName)) && !str_contains($currentPanel, $packageName) && !str_contains($currentPanel, 'name="package_ref"'),
    'the computer page only leads to the review, which names the package');
foreach ([$render(['package_preparing' => true]), $renderInstallation(['package_preparing' => true])] as $pending) {
    panel_check(str_contains($pending, 'A new package is being prepared. Until it is ready, the earlier package is still offered.'), 'both install views explain a pending choice');
}
panel_check(str_contains($html, $formTarget) && str_contains($html, $token)
    && str_contains($html, 'name="action" value="bitdefender_deploy"'), 'install posts to the computer with its CSRF token');
panel_check(str_contains($html, 'value="pkg_first"') && str_contains($html, 'value="pkg_second"')
    && str_contains($html, 'Desk &lt;img src=x&gt; &amp; &quot;AV&quot;') && !str_contains($html, $packageName)
    && str_contains($html, 'Server AV'), 'each offered package is present with its escaped name');
panel_check(str_contains($html, bd_deploy_warning_text('removes_competing_software'))
    && str_contains($html, bd_deploy_warning_text('edr_sensor_not_included')), 'the chosen packages retain their warnings');
panel_check(str_contains($html, 'data-cp-confirm="Install Bitdefender on this computer?"')
    && bd_test_button_confirms($html, 'bitdefender_deploy', 'Deploy Bitdefender'), 'the button and its dialog confirm an installation, with nothing to type');

$match = [
    'deployment' => ['state' => 'awaiting_enrollment', 'package_name' => 'Windows AV', 'created_at' => '2026-12-04', 'state_reason' => ''],
    'eligibility' => ['ok' => false, 'reason' => 'deployment_in_flight'],
    'may_request' => false, 'may_confirm_match' => true,
    'match_choices' => [
        ['endpoint_ref' => 'ep_first', 'name' => 'Front desk', 'fqdn' => 'desk.example.test', 'basis' => 'fqdn'],
        ['endpoint_ref' => 'ep_second', 'name' => 'Back desk', 'fqdn' => '', 'basis' => 'name'],
    ],
    'history' => [['occurred_at' => '2026-12-04', 'from_state' => 'installing', 'to_state' => 'awaiting_enrollment',
        'reason_code' => 'ok', 'source' => '<b>reported</b>']],
];
$html = $render($match);
panel_check(substr_count($html, '<form') === 1 && str_contains($html, $formTarget) && str_contains($html, $token)
    && str_contains($html, 'name="action" value="bitdefender_confirm_match"')
    && str_contains($html, 'name="endpoint_ref" value="ep_first"') && str_contains($html, 'name="endpoint_ref" value="ep_second"')
    && str_contains($html, 'desk.example.test'), 'authorized matching presents both candidates and posts to this computer');
panel_check(str_contains($html, 'Installation history') && str_contains($html, '<td>' . e(bd_deploy_state_text('awaiting_enrollment')) . '</td>')
    && str_contains($html, '&lt;b&gt;reported&lt;/b&gt;') && !str_contains($html, '<b>reported</b>'), 'history is visible and its text is escaped');
$unknown = mp_bd_protection_status(['report' => ['state' => 'unavailable']]);
$failedPanel = $render(['protection' => $unknown, 'eligibility' => ['ok' => false, 'reason' => 'customer_gateway_unavailable']]);
panel_check(str_contains($failedPanel, e("Milepost could not read this client's Bitdefender report just now ({$unknown['since']}). Reload the page to try again."))
    && !str_contains($failedPanel, bd_deploy_reason_text('customer_gateway_unavailable')) && $noControls($failedPanel),
    'a failed report explains how to reload once without offering installation');
$unread = $render(['protection' => $unknown] + $match);
panel_check(str_contains($unread, 'Can&#039;t tell') && str_contains($unread, 'Installation history')
    && str_contains($unread, 'bitdefender_confirm_match') && str_contains($unread, 'Back desk')
    && str_contains($render(['protection' => $unknown]), 'bitdefender_deploy'), 'a report failure keeps the normal receipt, choices and eligible forms');
panel_check(bd_deploy_reason_text('already_protected') === 'Bitdefender is already installed, so Milepost will not install it again.',
    'an installed product may still require attention');
$match['may_confirm_match'] = false;
$html = $render($match);
panel_check(str_contains($html, 'An admin or technician needs to decide') && $noControls($html), 'matching requires the existing role permission');
$check = ['deployment' => ['id' => 41, 'state' => 'pending_verification'] + $match['deployment'], 'may_settle' => true, 'history' => [], 'may_request' => false,
    'eligibility' => ['ok' => false, 'reason' => 'match_needs_answer'],
    'match_question' => [['endpoint_ref' => 'ep_first', 'name' => 'Front desk', 'fqdn' => '', 'last_seen_at' => null, 'answer' => null]]];
$html = $render($check);
panel_check(str_contains($html, 'Milepost cannot confirm this installation yet') && !str_contains($html, 'checks Bitdefender each time this page loads')
    && str_contains($html, 'Is this the same computer?') && strpos($html, 'Is this the same computer?') < strpos($html, 'value="bitdefender_not_installed"'), 'the open question comes before the answer it blocks');
panel_check(bd_test_form($html, 'bitdefender_not_installed')['typed'] === ['confirm'], 'the answer that Bitdefender is not installed is still typed');
$answerFirst = 'No installation can start until you answer the question above.';
$withoutQuestion = $render(['match_question' => []] + $check);
panel_check(str_contains($html, $answerFirst) && !str_contains($html, bd_deploy_reason_text('match_needs_answer'))
    && !str_contains($withoutQuestion, $answerFirst) && str_contains($withoutQuestion, bd_deploy_reason_text('match_needs_answer')),
    'only someone who sees the question is sent to it');

$placeholder = bd_deploy_render_panel_placeholder(['id' => '17" onclick="bad'], null, $tech);
$facts = bd_deploy_render_panel_placeholder($agent, $local, $tech);
panel_check(str_contains($facts, 'Sophos Endpoint Agent') && str_contains($facts, 'Dec 12') && str_contains($facts, 'Dec 11')
    && str_contains($facts, 'Oct 1') && str_contains($facts, e(bd_deploy_state_text('succeeded'))) && $noControls($facts),
    'the placeholder has local evidence and the receipt before any report arrives');
$error = bd_deploy_render_panel_error($tech);
foreach ([$placeholder, $error] as $card) {
    panel_check(str_contains($card, 'id="bitdefender-deploy"') && str_contains($card, '<h3>Bitdefender protection</h3>')
        && $noControls($card), 'status card keeps its heading and anchor without install controls');
}
panel_check(str_contains($placeholder, 'data-bd-panel-src="agent_bitdefender.php?id=17"') && !str_contains($placeholder, 'onclick')
    && str_contains($placeholder, 'aria-live="polite"') && str_contains($placeholder, "Checking this client's Bitdefender report…")
    && preg_match('~<noscript>.*?href="bitdefender\.php".*?</noscript>~s', $placeholder) === 1,
    'placeholder uses an integer id, announces progress and links to Protection without JavaScript');
panel_check(str_contains($error, 'could not check Bitdefender right now') && str_contains(strtolower($error), 'rest of the page is unaffected')
    && str_contains(strtolower($error), 'try again shortly') && !str_contains($error, 'data-bd-panel-src'), 'fragment error gives a safe next step');
echo "BITDEFENDER DEPLOY PANEL TESTS PASSED\n";
