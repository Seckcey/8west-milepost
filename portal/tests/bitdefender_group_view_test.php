<?php
/** What the review of several computers and its result say. No database and no Gateway. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
require_once __DIR__ . '/../lib/bitdefender_group_view.php';
if (!function_exists('csrf_token')) { function csrf_token(): string { return str_repeat('c', 64); } }

$cases = 0;
function view_check(bool $ok, string $label): void
{
    global $cases;
    if (!$ok) throw new RuntimeException($label);
    $cases++;
}
$draw = static function (callable $render, mixed ...$arguments): string {
    ob_start();
    $render(...$arguments);
    return (string)ob_get_clean();
};
$modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled');
$package = static fn(string $letter, string $name, string $removes = 'yes', array $warnings = []): array => ['package_ref' => 'pkg_' . str_repeat($letter, 32),
    'name' => $name, 'modules' => ['antimalware' => 'enabled', 'firewall' => 'unknown'] + $modules, 'removes_competitors' => $removes, 'warnings' => $warnings];
$computer = static fn(int $id, string $name, string $basis = 'ordinary'): array => ['agent' => ['id' => $id, 'display_name' => $name, 'hostname' => "HOST-$id"], 'basis' => $basis];
$empty = ['error' => null, 'packages' => [], 'package_preparing' => false, 'standard_package' => null, 'computers' => [], 'refused' => []];
$page = static function (array $view, array $facts = []) use ($draw, $empty): string {
    $view += $empty;
    foreach (array_keys($view['computers']) as $id) $facts[$id] = ($facts[$id] ?? []) + ['other_av' => [], 'online' => true];
    return $draw(bd_group_review_render(...), ['clientId' => 6, 'client' => ['name' => 'North & Co'], 'view' => $view, 'facts' => $facts,
        'token' => $view['computers'] === [] ? null : str_repeat('a', 48)]);
};
$ticks = static function (string $html): array {
    preg_match_all('/<input type="checkbox" name="agent_ids\[\]" value="(\d+)"( checked)?>/', $html, $found, PREG_SET_ORDER);
    return array_map(static fn(array $box): bool => isset($box[2]), array_column($found, null, 1));
};
$radios = static function (string $html): array {
    preg_match_all('/<input type="radio" name="package_ref" value="pkg_(.)[^"]+" required( checked)?>/', $html, $found, PREG_SET_ORDER);
    return array_map(static fn(array $box): bool => isset($box[2]), array_column($found, null, 1));
};

// The computers.
$three = [11 => $computer(11, ''), 12 => $computer(12, '<b>Desk</b>'), 13 => $computer(13, 'Away')];
$standard = static fn(string $letter): array => ['standard_package' => ['package_ref' => 'pkg_' . str_repeat($letter, 32), 'why' => 'automatic']];
$html = $page(['computers' => $three, 'packages' => [$package('a', 'North - Windows')]] + $standard('a'),
    [12 => ['other_av' => ['Sophos <1>', 'Avast']], 13 => ['online' => false]]);
view_check($ticks($html) === [11 => true, 12 => false, 13 => true], 'a computer with other antivirus starts without a tick');
view_check(str_contains($html, '<strong>HOST-11</strong>') && str_contains($html, '<strong>&lt;b&gt;Desk&lt;/b&gt;</strong>'), 'the display name, else the hostname, escaped');
view_check(!str_contains($html, 'Already has') && substr_count($html, '<small>Has ') === 1 && str_contains($html, '<small>Has Sophos &lt;1&gt;, Avast.</small>'), 'it says which antivirus');
view_check(preg_match('~<legend>Install on</legend>\s*<p class="bd-help">Milepost left 1 computer unticked because it already has another antivirus\. Tick it only if you want to install on it anyway\.</p>~', $html) === 1, 'and why it is not ticked');
view_check(substr_count($html, 'Offline.') === 1 && strpos($html, 'Offline.') > strpos($html, 'Away'), 'and which computer is offline');
view_check(substr_count($html, '<form') === 1 && str_contains($html, 'action="bitdefender_group.php?client_id=6"') && str_contains($html, 'North &amp; Co'), 'one form for this client');
view_check(str_contains($html, 'name="csrf" value="' . str_repeat('c', 64) . '"') && str_contains($html, 'name="review_token" value="' . str_repeat('a', 48) . '"'), 'with the form token and the review');
view_check(!str_contains($html, 'included protection'), 'no note about included protection');
view_check(str_contains($html, '<p>Installing takes up to 30 minutes and may need a restart. This review is valid for 15 minutes.</p>') && !str_contains($html, 'Pressing the button starts'), 'with a computer that is offline the button does not start every installation');
$html = $page(['computers' => $three, 'packages' => [$package('a', 'North - Windows')]] + $standard('a'), [11 => ['other_av' => ['Avast']], 12 => ['other_av' => ['Avast']], 21 => ['other_av' => ['Avast'], 'online' => false]]);
view_check(str_contains($html, '<p>Pressing the button starts the installation. Milepost does not ask again. It takes up to 30 minutes and the computer may need a restart. Press within 15 minutes, or open this review again.</p>') && str_contains($html, 'class="btn-primary">Install on the ticked computers</button>'), 'what the button does, how long it takes, and how long there is to decide');
view_check(str_contains($html, 'Milepost left 2 computers unticked because they already have another antivirus. Tick one only if you want to install on it anyway.'), 'only the computers that can be ticked count');
$html = $page(['computers' => [11 => $computer(11, 'A', 'staff_direct'), 12 => $computer(12, 'B')], 'packages' => [$package('a', 'North - Windows')]] + $standard('a'));
view_check(!str_contains($html, 'unticked'), 'nothing about boxes when all are ticked');
view_check(substr_count($html, "They do not use the client's included protection.") + substr_count($html, 'They do not use the client&#039;s included protection.') === 1, 'one note about included protection');

// The package.
view_check($radios($html) === [] && str_contains($html, '<input type="hidden" name="package_ref" value="pkg_' . str_repeat('a', 32) . '">')
    && str_contains($html, 'Package: <strong>North - Windows</strong>'), 'the only package is the standard one, so there is nothing to choose');
view_check(str_contains($html, 'Parts that are on: Antimalware. Not confirmed: Firewall. All other parts are off. It removes other antivirus.'), 'its parts and what it does to other antivirus');
$html = $page(['computers' => $three, 'packages' => [$package('a', 'By hand')]]);
view_check($radios($html) === ['a' => false] && !str_contains($html, 'type="hidden" name="package_ref"') && str_contains($html, 'Choose one package'), 'a single package that is not the standard one is never chosen for the person');
$two = ['computers' => $three, 'packages' => [$package('a', 'North <1>', 'no'), $package('b', 'By hand', 'unknown')]];
$html = $page($standard('b') + $two);
view_check($radios($html) === ['a' => false, 'b' => true] && str_contains($html, '<strong>By hand</strong> (standard)') && substr_count($html, '(standard)') === 1, 'the standard package is chosen and named');
view_check(!str_contains($html, '<details') && !str_contains($html, 'Package: <strong>') && !str_contains($html, 'type="hidden" name="package_ref"'),
    'nothing is folded away or said twice, so the page never shows another package than the chosen one');
$html = $page($two);
view_check($radios($html) === ['a' => false, 'b' => false] && !str_contains($html, '(standard)'), 'without a standard one the person picks');
view_check(str_contains($html, 'North &lt;1&gt;') && str_contains($html, 'It does not remove other antivirus, which may stop the installation.')
    && str_contains($html, 'Bitdefender has not confirmed whether it removes other antivirus.'), 'every package says what it does to other antivirus');
$warning = 'sample_warning';
view_check(str_contains($page(['computers' => $three, 'packages' => [$package('a', 'A', 'yes', [$warning])]]), e(bd_deploy_warning_text($warning))), 'and its warnings');
view_check(str_contains($page(['package_preparing' => true] + $two), e(MP_BD_EDR_PREPARING)) && !str_contains($html, e(MP_BD_EDR_PREPARING)), 'a replacement that is being made is announced');

// Computers that are not part of it.
$refuse = static fn(?array $agent, string $reason, string $message = 'Because <i>.'): array => ['agent' => $agent, 'reason' => $reason, 'message' => $message];
$left = [21 => $refuse($computer(21, 'Server <1>')['agent'], 'group_server'), 22 => $refuse($computer(22, 'Elsewhere')['agent'], 'group_other_client'),
    23 => $refuse($computer(23, 'Old')['agent'], 'endpoint_archived'), 24 => $refuse(null, 'group_other_client')];
$html = $page(['refused' => $left] + $two);
view_check(str_contains($html, 'Not in this installation') && str_contains($html, '<strong>Server &lt;1&gt;</strong>: Because &lt;i&gt;.') && str_contains($html, '<strong>Unknown computer</strong>'), 'each with its reason');
preg_match_all('/href="([^"]+)"/', $html, $links);
view_check($links[1] === [e(bd_customer_install_url(6, 21))] && str_contains($html, '>Review this computer</a>'), "only this client's own computers have a page to go to");
view_check(array_keys($ticks($html)) === [11, 12, 13], 'they cannot be ticked');
$html = $page(['refused' => $left]);
view_check(str_contains($html, 'Not in this installation') && !str_contains($html, '<form') && !str_contains($html, 'review_token'), 'nothing to install means no form');
$html = $page(['error' => 'No <answer>.']);
view_check(str_contains($html, '<p role="alert" class="alert">No &lt;answer&gt;.</p>') && !str_contains($html, '<form') && !str_contains($html, 'Not in this'), 'one sentence when nothing can be reviewed');

// The result.
$line = static fn(?string $name, ?string $outcome = null): array => bd_group_line(1, $name === null ? null : ['display_name' => $name, 'hostname' => 'PC'], [$outcome === null ? 'err' : 'ok',
    $outcome === 'recorded' ? BD_DEPLOY_ALREADY_RECORDED : 'Why <not>.', ...($outcome === null ? [] : [$outcome])]);
view_check(bd_group_line(7, ['display_name' => '', 'hostname' => 'DESK'], ['ok', 'Done.', 'started'])
    === ['agent_id' => 7, 'name' => 'DESK', 'ok' => true, 'outcome' => 'started', 'message' => 'Done.'] && $line(null)['name'] === null, 'one line for one answer');
$html = $draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('A', 'started'), $line('B', 'started')]]);
view_check(str_contains($html, 'role="status"') && str_contains($html, 'Installation started on 2 of 2 computers.') && substr_count($html, 'Started.') === 2, 'all started');
$html = $draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('A <1>', 'started'), $line('B'), $line(null)]]);
view_check(str_contains($html, 'role="alert"') && str_contains($html, 'Installation started on 1 of 3 computers.') && str_contains($html, '<strong>A &lt;1&gt;</strong>: Started.')
    && str_contains($html, '<strong>B</strong>: Why &lt;not&gt;.') && str_contains($html, '<strong>Unknown computer</strong>'), 'one line for each computer');
view_check(str_contains($draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('B')]]), 'No new installation started.'), 'none started');
$html = $draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('A <1>', 'started')]]);
view_check(str_contains($html, 'role="status"') && str_contains($html, '<strong>Installation started on A &lt;1&gt;.</strong>') && str_contains($html, 'It can take up to 30 minutes. This list follows it.') && !str_contains($html, '<li>') && !str_contains($html, ' of '), 'one computer is one sentence with its name');
$html = $draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('A', 'not_needed')]]);
view_check(str_contains($html, 'role="status"') && str_contains($html, 'No new installation started.') && str_contains($html, '<strong>A</strong>: Why &lt;not&gt;.')
    && !str_contains($html, 'Started.') && !str_contains($html, 'already started') && !str_contains($html, 'This list follows it'), 'an accepted request that needed no installation says why');
$html = $draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('A', 'recorded')]]);
view_check(str_contains($html, 'No new installation started.') && str_contains($html, '<strong>A</strong>: ' . BD_DEPLOY_ALREADY_RECORDED), 'the same one sent again');
$html = $draw(bd_group_result_render(...), ['error' => null, 'computers' => [$line('A', 'recorded'), $line('B', 'started'), $line('C', 'recorded')]]);
view_check(str_contains($html, 'role="status"') && str_contains($html, 'Installation started on 1 of 3 computers.') && str_contains($html, '2 were already started by this review.')
    && substr_count($html, 'Started.') === 1 && str_contains($html, '<strong>A</strong>: ' . BD_DEPLOY_ALREADY_RECORDED), 'sent again: what is new, and what was recorded before');
$session = [];
foreach ([[1, 6, 'first'], [1, 7, 'other client'], [2, 6, 'other tenant'], [1, 6, 'second']] as [$tenant, $client, $error]) bd_group_keep_result($session, $tenant, $client, ['error' => $error]);
view_check(bd_group_take_results($session, 1, 6) === [['error' => 'first'], ['error' => 'second']] && bd_group_take_results($session, 1, 6) === []
    && bd_group_take_results($session, 1, 7) === [['error' => 'other client']] && bd_group_take_results($session, 2, 6) === [['error' => 'other tenant']],
    'two results at the same moment are both shown, once, and only for their client and tenant');
foreach (range(1, 9) as $n) bd_group_keep_result($session, 1, 6, ['error' => (string)$n]);
view_check(array_column(bd_group_take_results($session, 1, 6), 'error') === ['5', '6', '7', '8', '9'], 'the session keeps five at most');
view_check($draw(bd_group_result_render(...), ['error' => 'Whole <no>.', 'computers' => []]) !== '' && trim($draw(bd_group_result_render(...), ['error' => 'Whole <no>.', 'computers' => []]))
    === '<p role="alert" class="alert">Whole &lt;no&gt;.</p>', 'the whole request refused');
view_check(bd_group_url(6, [11, 12]) === 'bitdefender_group.php?client_id=6&agent_ids%5B0%5D=11&agent_ids%5B1%5D=12' && bd_group_url(6) === 'bitdefender_group.php?client_id=6', 'the address of a review');
echo "BITDEFENDER GROUP VIEW TESTS PASSED ($cases checks)\n";
